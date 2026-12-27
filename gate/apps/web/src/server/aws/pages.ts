/**
 * The AWS gate's stores and page hooks (5b step 7, C74): what its
 * `ServedGate` carries besides the module and the flow's edge, so the
 * queue, the approval page, the vault page, the policy page, the proposals
 * pages and the agent API serve AWS records beside GitHub's. Step 10's
 * `aws/gate.ts` spreads `awsStores` and these hooks into its `ServedGate`.
 */
import { anyOperation, approvalSchemas, entityChipsFromAxes, type GrantError, lowerRuleAndGrantCapPolicy, modelSentence, operationSentence, type ReachPhrase, resolveScopeAxis, type ScopeAxis, type Sentence, titleWords } from "@scro/core"
import {
  awsActions,
  applyAwsEdits,
  awsAgentProposalIssue,
  awsApprovalContext,
  awsAskedAction,
  type AwsCallAction,
  awsChangeLines,
  awsDefaultPolicy,
  awsDiffLoosens,
  awsEditGuide,
  awsEditsWithoutEffect,
  awsEditText,
  awsShadowedAddedRules,
  awsShadowWarnings,
  type AwsGateTypes,
  awsGrantCapFor,
  awsGrantContains,
  awsGrantOffer,
  AwsGrantScope,
  awsGrantScopeOf,
  AwsGrantWidth,
  type AwsIntent,
  awsIntentTargetText,
  awsLetsThrough,
  awsNoGrantReason,
  AwsPolicy,
  awsPolicyDiff,
  awsPolicyEnds,
  AwsProposalChange,
  awsRuleChip,
  awsRuleReach,
  awsRuleWarnings,
  awsScopeAxesForAction,
  awsStopAskingDrafts,
  bedrockGrantSentence,
  bedrockTargetBaseModel,
  checkedAwsGrant,
  effectiveMatchers,
  isAwsHighImpact,
  isBedrockComposableAction,
  parseAwsIntent,
  awsPresenter,
  type AwsRule,
  awsReachWords,
} from "@scro/core/aws"
import { Effect, Option, Result, Schema } from "effect"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import { awsRuleLoopholes } from "../../lib/aws-policy-view"
import type { EntityChip } from "../../lib/approval-api"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { ProxyCredentials } from "../proxy-credentials"
import { checkedGrantWith } from "../vault/grant-offer"
import { awsCheckDraft, awsCredentialMoved } from "./account-checks"
import { withAwsLookups } from "./read-through"

/** The AWS gate's id (C4), as presets name it. */
export const awsGateId = "aws"

const stateJson = Schema.fromJsonString(approvalSchemas(AwsGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(AwsPolicy)
const editsJson = Schema.fromJsonString(AwsProposalChange)

/** The AWS gate's records, each store keyed by the gate. */
export const awsStores = {
  approvals: makeApprovalStore(awsGateId, { intent: parseAwsIntent, state: stateJson }),
  grants: makeGrantStore(awsGateId, Schema.fromJsonString(AwsGrantScope)),
  policies: makePolicyStore(awsGateId, policyJson, awsDefaultPolicy),
  proposals: makeProposalStore(awsGateId, { policy: policyJson, edits: editsJson }),
}

/** What an AWS grant covers in one line. */
export const awsGrantText = (scope: AwsGrantScope): string => {
  if (isBedrockComposableAction(scope.action)) {
    const m = effectiveMatchers(scope)
    const opText = m.operationMatch === "anyAction" ? `any ${scope.action} op` : `${scope.operation} (${scope.action})`
    const modelText =
      m.modelMatch === "any"
        ? "any model"
        : m.modelMatch === "baseModel"
          ? `${scope.baseModel ?? ""} (any region prefix)`
          : scope.targets.model?.name !== undefined
            ? scope.targets.model.name
            : scope.targets.guardrail?.name !== undefined
              ? `guardrail ${scope.targets.guardrail.name}`
              : "no target"
    const bucketText =
      scope.action === "bedrock.async_invoke" && scope.targets.bucket?.name !== undefined
        ? scope.keyPrefix !== undefined
          ? ` to s3://${scope.targets.bucket.name}/${scope.keyPrefix}`
          : scope.targets.key?.name !== undefined
            ? ` to s3://${scope.targets.bucket.name}/${scope.targets.key.name}`
            : ` to bucket ${scope.targets.bucket.name}`
        : ""
    const region = scope.targets.model?.region ?? scope.targets.guardrail?.region ?? scope.targets.bucket?.region
    const regionText = m.regionMatch === "any" ? "in any region" : region !== undefined ? `in ${region}` : "in this region"
    return `${opText} on ${modelText}${bucketText} ${regionText} of account ${scope.account}`
  }
  const targets = Object.entries(scope.targets).flatMap(([kind, target]) =>
    target === undefined || target.name === undefined || target.region === undefined
      ? []
      : [
          `${kind} ${awsIntentTargetText({
            name: target.name,
            region: target.region,
            ...(target.arn === undefined ? {} : { arn: target.arn }),
            ...(target.account === undefined ? {} : { account: target.account }),
          })}`,
        ],
  )
  const under = scope.keyPrefix === undefined ? "" : `, any key under ${scope.keyPrefix}`
  return `${scope.action} (${scope.operation}) in ${scope.account}: ${targets.length === 0 ? "no target" : targets.join(", ")}${under}`
}

const isWidth = Schema.is(AwsGrantWidth)

const awsWidthChip = (width: AwsGrantWidth): string => {
  switch (width) {
    case "exact":
      return "This target"
    case "keyPrefix":
      return "Same key prefix"
    case "exactAnyOp":
      return "Any op"
    case "exactAnyRegion":
      return "Any region"
    case "baseModel":
      return "Base model"
    case "baseModelAnyRegion":
      return "Base model, any region"
    case "anyModel":
      return "Any model"
    case "anyModelAnyRegion":
      return "Any model, any region"
  }
}

const bedrockText = (scope: AwsGrantScope): string => {
  const { bucket, key } = scope.targets
  if (scope.action !== "bedrock.async_invoke" || bucket?.name === undefined) return ""
  if (scope.keyPrefix !== undefined) return ` writing to s3://${bucket.name}/${scope.keyPrefix}`
  return key?.name === undefined ? ` writing to bucket ${bucket.name}` : ` writing to s3://${bucket.name}/${key.name}`
}

/** The approval sentence of a request or a grant: a Bedrock one names the model and the region on their own. */
const scopeSentence = (intent: AwsIntent, scope: AwsGrantScope): Sentence | undefined => {
  const title = awsPresenter.approval(intent)[0]?.title
  if (title === undefined) return undefined
  if (isBedrockComposableAction(scope.action)) {
    const m = effectiveMatchers(scope)
    const model = awsAskedAction(intent)?.targets.model?.name ?? scope.targets.model?.name
    const region = scope.targets.model?.region ?? scope.targets.guardrail?.region ?? scope.targets.bucket?.region ?? intent.request.signing?.region
    return modelSentence({
      ...(m.operationMatch === "anyAction" ? anyOperation(scope.action, awsReachWords[scope.action]) : { operation: titleWords(title) }),
      model:
        m.modelMatch === "any"
          ? "any model"
          : m.modelMatch === "baseModel"
            ? `${scope.baseModel ?? ""} (any region prefix)`
            : (model ?? (scope.targets.guardrail?.name === undefined ? "no model" : `guardrail ${scope.targets.guardrail.name}`)),
      place: m.regionMatch === "any" ? "in any region" : region === undefined ? "in this region" : `in ${region}`,
      rest: `${bedrockText(scope)} of account ${scope.account}`,
    })
  }
  const reached = Object.entries(scope.targets).flatMap(([kind, target]) => (target === undefined ? [] : [{ ...target, kind }]))
  if (reached.some((target) => target.name === undefined)) return undefined
  // A target outside the credential's account, or in one AWS did not name, says so on its own.
  const elsewhere = reached.some((target) => target.account !== scope.account)
  const targets = reached.map(({ kind, name, account }) =>
    account === scope.account ? `${kind} ${name}` : `${kind} ${name} ${account === undefined ? "(account unknown)" : `of account ${account}`}`,
  )
  if (targets.length === 0) return undefined
  const under = scope.keyPrefix === undefined ? "" : `, any key under ${scope.keyPrefix}`
  const regions = [...new Set(Object.values(scope.targets).flatMap((target) => (target?.region === undefined || target.region === "" ? [] : [target.region])))]
  return operationSentence({
    action: scope.action,
    operation: titleWords(title),
    target: `${targets.join(", ")}${under} ${elsewhere ? "with the credential of" : "in"} account ${scope.account}${regions.length === 0 ? "" : `, ${regions.join(", ")}`}`,
  })
}

/** The approval sentence of a Bedrock rule, which names no operation. */
const bedrockRuleSentence = (rule: AwsRule, phrase: ReachPhrase | undefined): Sentence => {
  const { model, baseModel, guardrail, bucket } = rule.when ?? {}
  return modelSentence({
    ...anyOperation(rule.action, phrase),
    model: model ?? (baseModel !== undefined ? `${baseModel} (any region prefix)` : guardrail !== undefined ? `guardrail ${guardrail}` : "any model"),
    place: rule.region === undefined ? "in any region" : `in ${rule.region}`,
    rest: `${bucket === undefined ? "" : ` writing to bucket ${bucket}`}${rule.account === undefined ? "" : ` of account ${rule.account}`}`,
  })
}

const requestSentence = (intent: AwsIntent): Sentence | undefined => {
  const action = awsAskedAction(intent)
  const scope = action === undefined ? undefined : awsGrantScopeOf({ agentId: intent.agentId, action, width: "exact", limit: { minutes: 1, uses: 1 } })
  return scope === undefined ? undefined : scopeSentence(intent, scope)
}

/** A width's chip, cap and what its grant lets the agent do, after "may". */
const widthWords = (policy: AwsPolicy, intent: AwsIntent, action: AwsCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const scope = awsGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
  if (scope === undefined) return undefined
  const cap = awsGrantCapFor(policy, action.action, width)
  const reach = isBedrockComposableAction(action.action) ? `run ${bedrockGrantSentence(intent, scope)}` : `do ${awsGrantText(scope)}`
  const parts = scopeSentence(intent, scope)
  return {
    chip: awsWidthChip(width),
    reach,
    ...(parts === undefined ? {} : { parts }),
    ...(cap === "none" ? {} : { cap }),
    ...(width === "exact" ? {} : { tone: "warning" as const }),
  }
}

/**
 * Resolves gate-owned AWS `ScopeAxis` descriptors (preserving `#76` `observable`
 * metadata and color tones) for an AWS approval.
 */
const awsRuntimeAxes = (policy: AwsPolicy, intent: AwsIntent, action: AwsCallAction): ReadonlyArray<ScopeAxis> => {
  const specs = awsScopeAxesForAction(action.action, { hasModel: action.targets.model !== undefined })
  if (specs.length === 0) return []
  if (!isBedrockComposableAction(action.action)) return specs
  const region = action.targets.model?.region ?? action.targets.guardrail?.region ?? action.targets.bucket?.region ?? intent.request.signing?.region ?? "This region"
  const baseModel = bedrockTargetBaseModel(action.targets.model)
  const offer = awsGrantOffer(policy, intent)
  const offered = new Set(offer?.choices.map((c) => c.width) ?? [])
  return specs.flatMap((spec): ReadonlyArray<ScopeAxis> => {
    if (spec.id === "model") {
      if (action.targets.model === undefined) return []
      return [
        resolveScopeAxis(spec, {
          options: [
            { id: "exact", label: action.targets.model.name, active: true },
            ...(baseModel === undefined ? [] : [{ id: "baseModel", label: baseModel, active: false }]),
            { id: "any", label: "Any model", active: false },
          ],
        }),
      ]
    }
    if (spec.id === "guardrail") {
      return action.targets.guardrail === undefined
        ? []
        : [resolveScopeAxis(spec, { options: [{ id: "exact", label: action.targets.guardrail.name, active: true }] })]
    }
    if (spec.id === "region") {
      return [
        resolveScopeAxis(spec, {
          options: [
            { id: "exact", label: region, active: true },
            { id: "any", label: "Any region", active: false },
          ],
        }),
      ]
    }
    if (spec.id === "operation") {
      if (!offered.has("exactAnyOp")) return []
      return [
        resolveScopeAxis(spec, {
          options: [
            { id: "exact", label: intent.request.operation, active: true, widthKey: "exact" },
            { id: "any", label: `Any ${action.action} op`, active: false, widthKey: "exactAnyOp" },
          ],
        }),
      ]
    }
    if (spec.id === "key") {
      if (!offered.has("keyPrefix")) return []
      return [
        resolveScopeAxis(spec, {
          options: [
            { id: "exact", label: "This key", active: true, widthKey: "exact" },
            { id: "prefix", label: "Same key prefix", active: false, widthKey: "keyPrefix" },
          ],
        }),
      ]
    }
    return [spec]
  })
}

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
const awsOptions = (policy: AwsPolicy, intent: AwsIntent) => {
  const action = awsAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    phrase: awsReachWords[action.action],
    offer: awsGrantOffer(policy, intent),
    capReason: awsActions[action.action].capReason,
    width: (width) => widthWords(policy, intent, action, width),
    preselected: undefined,
    scopeAxes: awsRuntimeAxes(policy, intent, action),
    drafts: awsStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: awsRuleChip(draft.rule),
      may: awsRuleReach(draft.rule),
      ...(isBedrockComposableAction(action.action) ? { parts: bedrockRuleSentence(draft.rule, awsReachWords[action.action]) } : {}),
      anyOf: draft.anyOf,
      highImpact: awsAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
  })
}

/**
 * Scro-verified structured target chips for AWS approvals (Bedrock, S3,
 * Secrets Manager, SSM Parameter Store), derived strictly from gate-owned
 * `awsScopeAxesForAction` descriptors. Never reads untrusted agent text or
 * free-text payload fields (D29).
 */
export const awsTargetChips = (intent: AwsIntent): ReadonlyArray<EntityChip> => {
  const action = awsAskedAction(intent)
  if (action === undefined) return []
  const axes = awsScopeAxesForAction(action.action, { hasModel: action.targets.model !== undefined })
  if (axes.length === 0) return []
  const region =
    action.targets.model?.region ??
    action.targets.guardrail?.region ??
    action.targets.bucket?.region ??
    action.targets.secret?.region ??
    action.targets.parameter?.region ??
    intent.request.signing?.region
  return entityChipsFromAxes(axes, {
    model: action.targets.model?.name,
    guardrail: action.targets.guardrail?.name,
    bucket: action.targets.bucket?.name,
    secret: action.targets.secret?.name,
    parameter: action.targets.parameter?.name,
    region,
    operation: intent.request.operation,
  })
}

export const awsApprovalPages: ApprovalPages<AwsGateTypes, GateServices> = {
  targetChips: awsTargetChips,
  parseIntent: parseAwsIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(AwsGrantScope),
  intentTitle: () => null,
  // No line of an AWS intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  grantOffer: awsGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = awsAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: AwsGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedAwsGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: awsApprovalContext,
  noGrantReason: (policy, intent) => awsNoGrantReason(policy, intent) ?? null,
  credentialMoved: awsCredentialMoved,
  // The "First time" lines name GitHub repos; AWS targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: awsGrantText,
  grantContains: awsGrantContains,
  grantReach: (scope) => `do ${awsGrantText(scope)}`,
  requestSentence,
  requestReach: () => null,
  letsThrough: awsLetsThrough,
  policyEnds: awsPolicyEnds,
  // An AWS grant keeps nothing out but what its width and facts leave: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: awsOptions,
  stopAsking: (policy, intent, reach, machine) => awsStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const awsPolicyPages: PolicyPages<AwsGateTypes> = {
  policySchema: AwsPolicy,
  agentGuide: { highImpact: isAwsHighImpact, edits: awsEditGuide },
  policyJson,
  editsSchema: AwsProposalChange,
  editsJson,
  applyEdits: applyAwsEdits,
  lowerDesiredPolicy: (base, desired) =>
    lowerRuleAndGrantCapPolicy(base, desired, [
      {
        name: "credentials",
        base: base.credentials ?? [],
        desired: desired.credentials ?? [],
        message: "AWS credential map changes (credentials) cannot be proposed via desired policy JSON; edit the AWS credential map separately.",
      },
      {
        name: "payloadVisibility",
        base: base.payloadVisibility ?? null,
        desired: desired.payloadVisibility ?? null,
        message: "payloadVisibility changes cannot be represented by policy proposal edits.",
      },
    ]),
  editText: awsEditText,
  ruleLoopholes: awsRuleLoopholes,
  shadowWarnings: awsShadowWarnings,
  shadowedAddedRules: awsShadowedAddedRules,
  changeNamesGate: true,
  checkDraft: (inForce, next, regions) => withAwsLookups(awsCheckDraft(inForce, next, regions)),
  credentialRegions: Effect.gen(function* () {
    const list = yield* Effect.option((yield* ProxyCredentials).list)
    const regions: Record<string, ReadonlyArray<string>> = {}
    for (const credential of Option.getOrElse(list, () => [])) {
      if (credential.gate === awsGateId && credential.sts_regions !== undefined && credential.sts_regions.length > 0) {
        regions[credential.id] = credential.sts_regions
      }
    }
    return regions
  }),
  // An AWS policy lists no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => awsDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = awsPolicyDiff(baseline, next)
      const loosens = awsDiffLoosens(diff)
      return {
        loosens,
        json: { loosens, tooLarge: diff.tooLargeToCompare, lines: awsChangeLines(diff), ruleWarnings: awsRuleWarnings(baseline, next) },
      }
    },
    agentIssue: (inForce, next) => awsAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => awsEditsWithoutEffect(inForce, next, edits),
  }),
}
