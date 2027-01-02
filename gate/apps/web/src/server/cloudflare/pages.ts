/**
 * The Cloudflare gate's stores and page hooks (C74): what its `ServedGate`
 * carries besides the module, so the queue, the approval page, the vault
 * page, the policy page, the proposals pages and the agent API serve its
 * records beside the other gates'.
 */
import { approvalSchemas, type ApprovalStateOf, entityChipsFromAxes, fact, type GrantError, GrantLimit, lowerRuleAndGrantCapPolicy, modelSentence, namedTarget, operationSentence, type OperationWords, reachChipOf, resolveScopeAxis, type ScopeAxis, type Sentence, shownName, teardownWidth } from "@scro/core"
import {
  anyResourceLabel,
  cloudflareActions,
  applyCloudflareEdits,
  checkedCloudflareGrant,
  cloudflareAgentProposalIssue,
  cloudflareApprovalContext,
  cloudflareAskedAction,
  type CloudflareCallAction,
  cloudflareChangeLines,
  cloudflareDefaultPolicy,
  cloudflareDiffLoosens,
  cloudflareEditGuide,
  cloudflareEditsWithoutEffect,
  cloudflareEditText,
  cloudflareShadowedAddedRules,
  cloudflareShadowWarnings,
  type CloudflareGateTypes,
  cloudflareGrantContains,
  cloudflareGrantOffer,
  CloudflareGrantScope,
  cloudflareGrantScopeOf,
  CloudflareGrantWidth,
  type CloudflareIntent,
  cloudflareIntentSummary,
  cloudflareLetsThrough,
  cloudflareModelAxis,
  cloudflareModelFamily,
  cloudflareNoGrantReason,
  cloudflareOperationAxis,
  CloudflarePolicy,
  cloudflarePolicyDiff,
  cloudflarePolicyEnds,
  cloudflarePreselectedWidth,
  CloudflareProposalChange,
  type CloudflareRule,
  cloudflareRuleReach,
  cloudflareScopeResources,
  cloudflareSelectable,
  cloudflareStopAskingFor,
  cloudflareTakesSeveral,
  cloudflareWorkerDimension,
  cloudflareScopeAxes,
  cloudflareScopeAxesForAction,
  cloudflareStopAskingDrafts,
  CloudflareTargetsSchema,
  isCloudflareHighImpact,
  isCloudflareModelAction,
  parseCloudflareIntent,
  stripCloudflareModelPrefix,
  cloudflarePresenter,
  cloudflareReachChip,
  cloudflareReachPhrase,
  cloudflareReachWords,
  cloudflarePolicyRules,
  cloudflareTargetNames,
  cloudflareTeardownCreate,
  cloudflareTeardownMode,
  cloudflareUnknownText,
  cloudflareWidthCapFor,
  cloudflareZoneReachChip,
  cloudflareZoneReachPhrase,
  isCloudflareZoneWidth,
  zoneScopeOf,
  zoneWidthTarget,
} from "@scro/core/cloudflare"
import { Effect, Result, Schema, SchemaTransformation } from "effect"
import { gateApprovalOptions, operationOf, shortAnySentence, shortOperationSentence, teardownWords } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import { ruleLoopholesWith } from "../../lib/policy-view"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

/** The Cloudflare gate's id (C4), as presets name it. */
export const cloudflareGateId = "cloudflare"

/**
 * Pre-PR Cloudflare DNS `anyOperation` scopes omitted `targets.recordType`.
 * Live grant enforcement (`makeGrantStore`, `checkedCloudflareGrant`,
 * `grantScopeJson`) stays strictly on `CloudflareGrantScope`, while
 * `stateJson` tolerates pre-PR `Approved`/`Consumed` rows in SQLite by
 * decoding their legacy `grant` as `null` so upgrades never crash
 * `makeApprovalStore`.
 */
const LegacyDnsAnyOpGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: Schema.Literals(["dns.record_write", "dns.record_delete"]),
  width: Schema.Literal("anyOperation"),
  targets: CloudflareTargetsSchema,
  limit: GrantLimit,
}).check(Schema.makeFilter((scope) => (scope.targets.recordType === undefined ? undefined : "modern DNS anyOperation grant")))

const StoredCloudflareGrantScope = Schema.Union([CloudflareGrantScope, LegacyDnsAnyOpGrantScope])
const storedStateSchema = approvalSchemas(StoredCloudflareGrantScope).ApprovalState
const liveStateSchema = approvalSchemas(CloudflareGrantScope).ApprovalState
const isLiveCloudflareGrantScope = Schema.is(CloudflareGrantScope)

const stripLegacyGrant = (state: typeof storedStateSchema.Type): ApprovalStateOf<CloudflareGrantScope> => {
  if (state._tag === "Approved" || state._tag === "Consumed") {
    return { ...state, grant: state.grant !== null && isLiveCloudflareGrantScope(state.grant) ? state.grant : null }
  }
  return state
}

export const cloudflareStateJson: Schema.Codec<ApprovalStateOf<CloudflareGrantScope>, string> = Schema.fromJsonString(
  storedStateSchema.pipe(
    Schema.decodeTo(
      liveStateSchema,
      SchemaTransformation.transform({
        decode: stripLegacyGrant,
        encode: (state) => state,
      }),
    ),
  ),
)

const stateJson = cloudflareStateJson
const policyJson = Schema.fromJsonString(CloudflarePolicy)
const editsJson = Schema.fromJsonString(CloudflareProposalChange)

/** The Cloudflare gate's records, each store keyed by the gate. */
export const cloudflareStores = {
  approvals: makeApprovalStore(cloudflareGateId, { intent: parseCloudflareIntent, state: stateJson }),
  grants: makeGrantStore(cloudflareGateId, Schema.fromJsonString(CloudflareGrantScope)),
  policies: makePolicyStore(cloudflareGateId, policyJson, cloudflareDefaultPolicy),
  proposals: makeProposalStore(cloudflareGateId, { policy: policyJson, edits: editsJson }),
}

const isShown = (value: string | undefined): value is string => value !== undefined && value !== "(none)" && value !== "(unknown)"

/** What a Cloudflare grant covers in one line: `worker.deploy (any operation) on worker/api`. */
export const cloudflareGrantText = (signed: CloudflareGrantScope): string => {
  const scope = zoneScopeOf(signed)
  const { zone, account, object, key } = scope.targets
  const resource = scope.resources === undefined ? scope.targets.resource : scope.resources.join(", ")
  if (scope.width === teardownWidth) return `${scope.deletes ?? scope.action} of only the D1 database its create makes in account ${account ?? "(unknown)"}`
  if (isCloudflareZoneWidth(scope.width)) return `${scope.action} (any operation) on ${zoneWidthTarget(scope)}`
  const anyZone = scope.action === "worker.route_write" && zone === cloudflareUnknownText
  const anyDomain = scope.action === "access.app_write" && scope.resources === undefined && scope.targets.resource?.startsWith("access/") === true
  const shownZone = isShown(zone) ? zone : anyZone ? "on any zone" : undefined
  const shownAccount = isShown(account) ? account : undefined
  const shownItem = isShown(object) ? `object ${shownName(object)}` : isShown(key) ? `key ${shownName(key)}` : undefined
  if (scope.action === "ai.invoke" && (scope.width === "modelFamily" || scope.width === "anyModel" || resource?.startsWith("model/") === true)) {
    const how = scope.width === "exact" ? (scope.operationId ?? "this operation") : "any ai.invoke op"
    const target = scope.width === "anyModel" ? "any model" : (resource ?? "this model")
    const inAccount = shownAccount === undefined ? "" : ` in account ${shownAccount}`
    return `${scope.action} (${how}) on ${target}${inAccount}`
  }
  if (scope.width === "anyResource") {
    const label = anyResourceLabel(scope.action, scope.targets.resource)
    const where = label.replace(/ in this account$/, shownAccount === undefined ? "" : ` in account ${shownAccount}`)
    return `${scope.action} (any operation) on ${where}`
  }
  const qualifiers = [
    ...(shownItem === undefined ? [] : [shownItem]),
    ...(shownZone === undefined ? [] : [shownZone]),
    ...(anyDomain ? ["on any domain"] : []),
  ]
  const where = isShown(resource)
    ? qualifiers.length === 0
      ? resource
      : `${resource} (${qualifiers.join(", ")})`
    : anyZone
      ? `any zone${shownAccount === undefined ? "" : ` in account ${shownAccount}`}`
      : shownZone !== undefined
        ? `zone ${shownZone}`
        : shownAccount !== undefined
          ? `account ${shownAccount}`
          : ""
  const how = scope.width === "anyOperation" ? "any operation" : (scope.operationId ?? "this operation")
  const ofType = isShown(scope.targets.recordType) ? ` of type ${scope.targets.recordType}` : ""
  return `${scope.action} (${how})${where === "" ? "" : ` on ${where}`}${ofType}`
}

const isWidth = Schema.is(CloudflareGrantWidth)

/** The width a deploy's, a tail's or a D1 export's page opens on, and why. */
const opensOn = (action: CloudflareCallAction) => {
  const width = cloudflarePreselectedWidth(action)
  if (width === undefined) return undefined
  if (action.action === "r2.upload_part") return { width, why: "An upload sends many parts like this, so this covers them." }
  if (width === "exact") return { width, why: "It asks for its progress with more requests like this, so this covers them." }
  return { width, why: action.action === "worker.tail" ? "Closing the log stream is a request too, so this covers it." : "A deploy sends several requests like this, so this covers those." }
}

/** Whether the action runs a Workers AI model, whose sentence names the model on its own. */
const isModelTarget = (action: Pick<CloudflareCallAction, "action" | "resource">): boolean =>
  action.action === "ai.invoke" && action.resource?.startsWith("model/") === true

/** `widthWords` of a width that reaches several targets of one zone. */
const zoneWidthWords = (action: CloudflareCallAction, scope: CloudflareGrantScope, sentenced: boolean) => {
  const { resource = "", recordType = "" } = scope.targets
  const chip =
    action.action === "security.write"
      ? "All security settings and rulesets"
      : action.action === "zone.settings_write"
        ? "Any zone setting"
        : action.action === "dns.settings_write"
          ? "Any DNS setting"
          : resource === "record/*"
          ? `Any ${recordType} record`
          : resource.slice("record/".length)
  const { parts, scopeDetail } = shortAnySentence(action.action, cloudflareZoneReachPhrase(action.action, resource), cloudflareZoneReachChip(action.action, resource), zoneWidthTarget(scope))
  return {
    chip,
    reach: `do ${cloudflareGrantText(scope)}`,
    ...(scopeDetail === undefined ? {} : { scopeDetail }),
    ...(sentenced ? { parts } : {}),
    ...(scope.width === "anyInZone" ? { tone: "warning" as const } : {}),
  }
}

/** A width's chip and what its grant lets the agent do, after "may". */
const widthWords = (policy: CloudflarePolicy, intent: CloudflareIntent, action: CloudflareCallAction, operation: OperationWords | undefined, width: string) => {
  if (!isWidth(width)) return undefined
  const scope = cloudflareGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
  if (scope === undefined) return undefined
  const cap = cloudflareWidthCapFor(policy, action, width)
  const create = width === teardownWidth ? cloudflareTeardownCreate(action) : undefined
  if (create !== undefined && cap !== "none") {
    return teardownWords(create, operation, cloudflarePresenter.approval(intent), cloudflareIntentSummary(intent), `do ${cloudflareGrantText(scope)}`, cap)
  }
  if (isCloudflareZoneWidth(width)) return { ...zoneWidthWords(action, scope, operation !== undefined), ...(cap === "none" ? {} : { cap }) }
  const hasObject = isShown(action.object)
  const hasKey = isShown(action.key)
  const isAnyResource = width === "anyResource"
  const r2Jurisdiction =
    isAnyResource && action.action === "r2.object_write"
      ? (/^bucket\/([^/]+)\/\*$/.exec(scope.targets.resource ?? "")?.[1] ?? "default")
      : undefined
  const chip =
    width === "modelFamily"
      ? stripCloudflareModelPrefix(scope.targets.resource ?? "Model family")
      : width === "anyModel"
        ? "Any model"
        : isAnyResource
          ? action.action === "d1.query" || action.action === "d1.write"
            ? "Any D1 database"
            : action.action === "kv.write"
              ? "Any KV namespace"
              : r2Jurisdiction !== undefined && r2Jurisdiction !== "default"
                ? `Any ${r2Jurisdiction} R2 bucket`
                : "Any R2 bucket"
          : action.action === "r2.upload_part"
            ? "This upload"
            : hasObject
            ? width === "anyOperation"
              ? "Any object"
              : "This object"
            : hasKey
              ? width === "anyOperation"
                ? "Any key"
                : "This key"
              : width === "anyOperation"
                ? "Any operation"
                : "This operation"
  const dropItem = width === "anyOperation" && (hasObject || hasKey)
  const baseTarget =
    operation !== undefined && isShown(action.resource) && (action.unknown.includes("zone") || dropItem)
      ? `${namedTarget(cloudflareTargetNames, action.resource)}${
          action.action === "worker.route_write" && action.unknown.includes("zone")
            ? " (on any zone)"
            : !action.unknown.includes("zone") && isShown(action.zone)
              ? ` (${action.zone})`
              : ""
        }`
      : operation?.target
  const recordTypeClause: Sentence =
    width === "anyOperation" && isShown(scope.targets.recordType)
      ? [{ kind: "word", text: " " }, fact(`of type ${scope.targets.recordType}`)]
      : []
  const widePhrase = action.action === "d1.write" ? "change, import into or undelete" : cloudflareReachPhrase(action.action, action.resource)
  const chipOverride =
    action.action === "d1.write" && isAnyResource
      ? { chip: "manage", joins: "", scopeDetail: "Covers changing, importing into or undeleting any D1 database." }
      : cloudflareReachChip(action.action, action.resource)
  const modelWide =
    isModelTarget(action) && width !== "exact"
      ? reachChipOf(action.action, cloudflareReachWords[action.action], chipOverride)
      : undefined
  const wideSentence =
    operation === undefined || isModelTarget(action)
      ? undefined
      : isAnyResource
        ? shortAnySentence(action.action, widePhrase, chipOverride, anyResourceLabel(action.action, scope.targets.resource))
        : shortOperationSentence(operation, chipOverride, {
            any: width === "anyOperation" || action.action === "r2.upload_part",
            ...(baseTarget === undefined ? {} : { target: baseTarget }),
          })
  const scopeDetail = modelWide?.scopeDetail ?? wideSentence?.scopeDetail
  return {
    chip,
    reach: `do ${cloudflareGrantText(scope)}`,
    ...(scopeDetail === undefined ? {} : { scopeDetail }),
    ...(operation === undefined
      ? {}
      : {
          parts: isModelTarget(action)
            ? modelSentence({
                ...(modelWide === undefined
                  ? { operation: operation.operation }
                  : { operation: modelWide.chip, joins: modelWide.joins }),
                model: width === "anyModel" ? "any model" : stripCloudflareModelPrefix(scope.targets.resource ?? operation.target),
              })
            : [
                ...(wideSentence?.parts ?? []),
                ...recordTypeClause,
              ],
        }),
    ...(cap === "none" ? {} : { cap }),
    ...(width === "anyResource" || width === "modelFamily" || width === "anyModel" ? { tone: "warning" as const } : {}),
  }
}

const stopAskingChip = (reach: string, resource: string | undefined, zone: string | undefined): string => {
  if (reach === "account") return "whole account"
  if (reach === "anyModel") return "Any model"
  if (reach === "modelFamily") return resource === undefined ? "Model family" : stripCloudflareModelPrefix(resource)
  if (reach === "exact") return resource === undefined ? "This model" : stripCloudflareModelPrefix(resource)
  return resource !== undefined ? namedTarget(cloudflareTargetNames, resource) : zone === undefined ? "" : `zone ${zone}`
}

/**
 * The approval sentence for a Cloudflare "from now on" rule: avoids doubled
 * `in zone ... in account ...` prepositions and keeps `when` clauses separate
 * from the `target` picker.
 */
const cloudflareDraftParts = (action: CloudflareCallAction, rule: CloudflareRule): { readonly parts: Sentence; readonly scopeDetail?: string | undefined } => {
  const account = rule.account ?? "*"
  const chipOverride = cloudflareReachChip(action.action, rule.resource)
  if (rule.resource === undefined && rule.zone === undefined) {
    if (action.action === "d1.query") return shortAnySentence(action.action, cloudflareReachPhrase(action.action, undefined), chipOverride, "any D1 database in this account")
    if (action.action === "d1.write") return shortAnySentence(action.action, "create, change, import into or restore", { chip: "manage", joins: "", scopeDetail: "Covers creating, changing, importing into or restoring any D1 database." }, "any D1 database in this account")
    if (action.action === "kv.write") return shortAnySentence(action.action, "write any value to, create or rename", { chip: "manage", joins: "", scopeDetail: "Covers writing any value to, creating or renaming any KV namespace." }, "any KV namespace in this account")
    if (action.action === "r2.object_write") return shortAnySentence(action.action, cloudflareReachPhrase(action.action, undefined), chipOverride, "any R2 bucket in this account")
  }
  const target =
    rule.resource !== undefined
      ? `${namedTarget(cloudflareTargetNames, rule.resource)}${rule.zone === undefined ? "" : ` (${rule.zone})`} in account ${account}`
      : rule.zone !== undefined
        ? `zone ${rule.zone} (account ${account})`
        : `anything in account ${account}`
  const whenClauses = [
    ...(rule.when?.recordType === undefined ? [] : [`of type ${rule.when.recordType}`]),
    ...(rule.when?.secretBindings === undefined ? [] : [rule.when.secretBindings ? "whose code can read a secret" : "whose code can read no secret"]),
  ]
  const base = shortAnySentence(action.action, cloudflareReachPhrase(action.action, rule.resource), chipOverride, target)
  return whenClauses.length === 0
    ? base
    : {
        parts: [...base.parts, { kind: "word", text: " " }, fact(whenClauses.join(", "))],
        ...(base.scopeDetail === undefined ? {} : { scopeDetail: base.scopeDetail }),
      }
}

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
/** The asked action in words, for the approval sentence. */
const operationIn = (intent: CloudflareIntent) => {
  const action = cloudflareAskedAction(intent)
  return action === undefined ? undefined : operationOf(action, cloudflarePresenter.approval(intent), cloudflareIntentSummary(intent), { [action.action]: cloudflareReachPhrase(action.action, action.resource) }, cloudflareTargetNames)
}

/** The approval sentence of the request: its operation on its target. */
const requestSentence = (intent: CloudflareIntent) => {
  const operation = operationIn(intent)
  const action = cloudflareAskedAction(intent)
  if (operation === undefined || action === undefined) return undefined
  return isModelTarget(action) && action.resource !== undefined
    ? modelSentence({ operation: operation.operation, model: stripCloudflareModelPrefix(action.resource) })
    : operationSentence(operation)
}

const cloudflareOptions = (policy: CloudflarePolicy, intent: CloudflareIntent) => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    phrase: cloudflareReachPhrase(action.action, action.resource),
    offer: cloudflareGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: cloudflareActions[action.action].capReason,
    width: (width) => widthWords(policy, intent, action, operationIn(intent), width),
    preselected: opensOn(action),
    scopeAxes: cloudflareRuntimeAxes(policy, intent),
    drafts: cloudflareStopAskingDrafts(policy, intent).map((draft) => {
      const modelDraftChip = isModelTarget(action) ? reachChipOf(action.action, cloudflareReachWords[action.action], cloudflareReachChip(action.action, draft.rule.resource)) : undefined
      const builtDraft = isModelTarget(action) ? undefined : cloudflareDraftParts(action, draft.rule)
      return {
        reach: draft.reach,
        chip: stopAskingChip(draft.reach, draft.rule.resource, draft.rule.zone),
        may: cloudflareRuleReach(draft.rule),
        ...(isModelTarget(action) && modelDraftChip !== undefined
          ? {
              parts: modelSentence({
                operation: modelDraftChip.chip,
                joins: modelDraftChip.joins,
                model: draft.rule.resource === undefined || draft.rule.resource === "model/*" ? "any model" : stripCloudflareModelPrefix(draft.rule.resource),
              }),
              ...(modelDraftChip.scopeDetail === undefined ? {} : { scopeDetail: modelDraftChip.scopeDetail }),
            }
          : builtDraft !== undefined
            ? {
                parts: builtDraft.parts,
                ...(builtDraft.scopeDetail === undefined ? {} : { scopeDetail: builtDraft.scopeDetail }),
              }
            : {}),
        anyOf: draft.anyOf,
        highImpact: cloudflareAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
  })
}

/** Scro-verified structured target chips for Cloudflare approvals derived from `cloudflareScopeAxes` (D29). */
export const cloudflareTargetChips = (intent: CloudflareIntent) => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return []
  if (action.action === "ai.invoke") {
    const hasModel = isCloudflareModelAction(action)
    const axes = cloudflareScopeAxesForAction(action.action, { hasModel })
    return entityChipsFromAxes(axes, {
      ...(hasModel && action.resource !== undefined ? { model: stripCloudflareModelPrefix(action.resource) } : {}),
      operation: action.operationId,
    })
  }
  return entityChipsFromAxes(cloudflareScopeAxes, {
    resource: action.resource,
    zone: action.unknown.includes("zone") ? undefined : action.zone,
    operation: action.operationId,
  })
}

const cloudflareRuntimeAxes = (policy: CloudflarePolicy, intent: CloudflareIntent): ReadonlyArray<ScopeAxis> => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return []
  if (action.action === "ai.invoke") {
    if (!isCloudflareModelAction(action) || action.resource === undefined) {
      return action.operationId === "" ? [] : [cloudflareOperationAxis]
    }
    const model = stripCloudflareModelPrefix(action.resource)
    const family = cloudflareModelFamily(action.resource)
    const offer = cloudflareGrantOffer(policy, intent)
    const offered = new Set(offer?.choices.map((c) => c.width) ?? [])
    return [
      resolveScopeAxis(cloudflareModelAxis, {
        options: [
          { id: "exact", label: model, active: true },
          ...(family === undefined ? [] : [{ id: "modelFamily", label: stripCloudflareModelPrefix(family), active: false }]),
          { id: "any", label: "Any model", active: false },
        ],
      }),
      ...(offered.has("anyOperation")
        ? [
            resolveScopeAxis(cloudflareOperationAxis, {
              options: [
                { id: "exact", label: action.operationId, active: true, widthKey: "exact" },
                { id: "any", label: "Any ai.invoke op", active: false, widthKey: "anyOperation" },
              ],
            }),
          ]
        : []),
    ]
  }
  return cloudflareScopeAxes.filter((axis) => {
    if (axis.id === "model") return false
    if (axis.targetSlot === "resource") return isShown(action.resource)
    if (axis.targetSlot === "zone") return !action.unknown.includes("zone") && isShown(action.zone)
    return action.operationId !== ""
  })
}

export const cloudflareApprovalPages: ApprovalPages<CloudflareGateTypes, GateServices> = {
  targetChips: cloudflareTargetChips,
  parseIntent: parseCloudflareIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(CloudflareGrantScope),
  intentTitle: () => null,
  // No line of a Cloudflare intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  // A pick the policy no longer asks about for every Worker falls back to the request's own, which the vault page then shows.
  grantOffer: (policy, intent, chosen) => {
    const own = cloudflareAskedAction(intent)?.resource
    const selected = [...new Set(chosen?.selected ?? [])].filter((r) => r !== own)
    return cloudflareGrantOffer(policy, intent, cloudflareSelectable(policy, intent, selected).length === selected.length ? selected : [])
  },
  checkedGrant: (policy, intent, text, known) => {
    const action = cloudflareAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: CloudflareGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) => {
        const others = scope.resources?.filter((r) => r !== action.resource) ?? []
        if (cloudflareSelectable(policy, intent, others).length !== others.length) return Result.fail("The policy in force does not allow this grant.")
        return scope.width === teardownWidth && (intent.actions.length !== 1 || cloudflareTeardownMode(policy, intent.agentId, action) !== "ask")
          ? Result.fail("The policy in force does not allow this grant.")
          : Result.mapError(
              checkedCloudflareGrant(
                policy,
                { agentId: intent.agentId, instanceId: intent.instanceId, action, known: known === "committed" ? cloudflareScopeResources(scope) : known },
                scope,
                text,
              ),
              (error: GrantError) => error.message,
            )
      },
    })
  },
  approvalContext: cloudflareApprovalContext,
  noGrantReason: (policy, intent) => cloudflareNoGrantReason(policy, intent) ?? null,
  // The proxy process chooses the credential by its placeholder, and the intent records no account it read: it cannot move.
  credentialMoved: () => Effect.succeed(false),
  // The "First time" lines name GitHub repos; Cloudflare targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: cloudflareGrantText,
  grantContains: cloudflareGrantContains,
  bundleReach: (scope) => (zoneScopeOf(scope).width === "anyInZone" ? cloudflareGrantText(scope) : undefined),
  grantReach: (scope) => `do ${cloudflareGrantText(scope)}`,
  requestSentence,
  requestReach: (intent) => `do ${cloudflareIntentSummary(intent)}`,
  letsThrough: cloudflareLetsThrough,
  policyEnds: cloudflarePolicyEnds,
  // A Cloudflare grant keeps nothing out but what its width leaves: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: cloudflareOptions,
  stopAsking: cloudflareStopAskingFor,
  selection: {
    axis: (policy, intent) => {
      const action = cloudflareAskedAction(intent)
      if (action?.account === undefined || action.resource === undefined || !cloudflareTakesSeveral(action)) return null
      if (cloudflareWidthCapFor(policy, action, "anyOperation") === "none") return null
      return {
        dimension: cloudflareWorkerDimension.dimension,
        partition: action.account,
        current: action.resource,
        labelOf: (value) => value.replace(/^worker\//, ""),
        width: "anyOperation",
        reach: "resource",
        noun: "Worker",
        plural: "Workers",
      }
    },
    selectable: cloudflareSelectable,
  },
}

export const cloudflarePolicyPages: PolicyPages<CloudflareGateTypes> = {
  policySchema: CloudflarePolicy,
  agentGuide: { highImpact: isCloudflareHighImpact, edits: cloudflareEditGuide },
  policyJson,
  editsSchema: CloudflareProposalChange,
  editsJson,
  applyEdits: applyCloudflareEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: cloudflareEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(cloudflarePolicyRules, rule),
  shadowWarnings: cloudflareShadowWarnings,
  shadowedAddedRules: cloudflareShadowedAddedRules,
  changeNamesGate: true,
  // A Cloudflare policy names no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => cloudflareDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = cloudflarePolicyDiff(baseline, next)
      const loosens = cloudflareDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: cloudflareChangeLines(diff), ruleWarnings: [] } }
    },
    agentIssue: (inForce, next) => cloudflareAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => cloudflareEditsWithoutEffect(inForce, next, edits),
  }),
}
