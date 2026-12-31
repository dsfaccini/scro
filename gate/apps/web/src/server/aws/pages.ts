/**
 * The AWS gate's stores and page hooks (5b step 7, C74): what its
 * `ServedGate` carries besides the module and the flow's edge, so the
 * queue, the approval page, the vault page, the policy page, the proposals
 * pages and the agent API serve AWS records beside GitHub's. Step 10's
 * `aws/gate.ts` spreads `awsStores` and these hooks into its `ServedGate`.
 */
import { approvalSchemas, choice, entityChipsFromAxes, fact, type GrantError, lowerRuleAndGrantCapPolicy, modelSentence, operationSentence, type ReachChip, reachChipOf, type ReachPhrase, resolveScopeAxis, type ScopeAxis, type Sentence, sentence, titleWords } from "@scro/core"
import {
  awsActions,
  type AwsActionFacts,
  type AwsActionName,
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
  type AwsGrantScopeTarget,
  awsGrantScopeOf,
  AwsGrantWidth,
  type AwsIntent,
  type AwsIntentAction,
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
  awsShownTargets,
  awsStopAskingDrafts,
  type AwsTargetKind,
  awsTargetKinds,
  bedrockGrantSentence,
  bedrockTargetBaseModel,
  checkedAwsGrant,
  effectiveMatchers,
  isAwsHighImpact,
  isBedrockComposableAction,
  parseAwsIntent,
  awsPresenter,
  type AwsRule,
  awsReachChips,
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
import { awsBindBundleScope, awsProposalEvidence, awsProposalReach } from "./credential-mapping"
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
  const operation = effectiveMatchers(scope).operationMatch === "upload" ? "any upload call" : scope.operation
  const settings = scope.facts.settings === undefined ? "" : ", with the same settings"
  return `${scope.action} (${operation}) in ${scope.account}: ${targets.length === 0 ? "no target" : targets.join(", ")}${under}${settings}`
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

const bedrockOutputParts = (
  bucketName: string | undefined,
  keyName: string | undefined,
  keyPrefix: string | undefined,
  bucketAccountNote = "",
): Sentence => {
  if (bucketName === undefined) return []
  const note: Sentence = bucketAccountNote === "" ? [] : [{ kind: "word", text: " " }, fact(bucketAccountNote)]
  if (keyPrefix !== undefined) return [...sentence` writing to ${choice("key", `any key under s3://${bucketName}/${keyPrefix}`)}`, ...note]
  return keyName === undefined
    ? [...sentence` writing to ${choice("key", `bucket ${bucketName}`)}`, ...note]
    : [...sentence` writing to ${choice("key", `s3://${bucketName}/${keyName}`)}`, ...note]
}

const targetKindWord = (kind: AwsTargetKind): string => {
  switch (kind) {
    case "securityGroup":
      return "security group"
    case "keyPair":
      return "key pair"
    case "logGroup":
      return "log group"
    case "vpc":
      return "VPC"
    default:
      return kind
  }
}

const pluralKindWord = (kind: AwsTargetKind): string => {
  const word = targetKindWord(kind)
  return word === "VPC" ? "VPCs" : `${word}s`
}

const factsParts = (action: AwsActionName, facts: AwsActionFacts, reach: "request" | "grant" = "request"): Sentence => {
  const notes: Array<string> = []
  if (facts.decrypts === true) notes.push("with decryption")
  if (facts.parameterVersion !== undefined) notes.push(`version ${facts.parameterVersion}`)
  if (facts.versionId !== undefined) notes.push(action === "object.delete" ? `version ${facts.versionId}, permanent` : `version ${facts.versionId}`)
  if (facts.versionStage !== undefined) notes.push(`stage ${facts.versionStage}`)
  if (facts.createsOnly === true) notes.push("creates only")
  else if (facts.createsOnly === false) notes.push("may replace")
  if (facts.bypassesGovernance === true) notes.push("bypassing governance retention")
  if (facts.recursive === true) notes.push("recursively")
  if (facts.dryRun === true) notes.push("dry run")
  if (reach === "grant" && facts.settings !== undefined) notes.push("same settings")
  return notes.length === 0 ? [] : [{ kind: "word", text: " (" }, fact(notes.join(", ")), { kind: "word", text: ")" }]
}

const formatTargetsPhrase = (
  targets: Readonly<Partial<Record<AwsTargetKind, AwsGrantScopeTarget | undefined>>>,
  credentialAccount: string | undefined,
  keyPrefix: string | undefined,
): string | undefined => {
  const reached = awsTargetKinds.flatMap((kind) => {
    const target = targets[kind]
    return target === undefined ? [] : [{ ...target, kind }]
  })
  if (reached.some((target) => target.name === undefined)) return undefined
  if (reached.length === 0) return undefined
  const hasBucket = targets.bucket !== undefined
  const bucketAccount = targets.bucket?.account
  const elsewhere = credentialAccount !== undefined && reached.some((target) => target.account !== credentialAccount)
  const items = reached.map(({ kind, name, account }) => {
    const sameAsBucket = kind === "key" && hasBucket && account === bucketAccount
    const note =
      sameAsBucket || credentialAccount === undefined || account === credentialAccount
        ? ""
        : account === undefined
          ? " (account unknown)"
          : ` of account ${account}`
    return `${targetKindWord(kind)} ${name ?? ""}${note}`
  })
  const under = keyPrefix === undefined ? "" : `, any key under ${keyPrefix}`
  const regions = [...new Set(reached.flatMap((target) => (target.region === undefined || target.region === "" ? [] : [target.region])))]
  const accountText = credentialAccount === undefined ? "" : ` ${elsewhere ? "with the credential of" : "in"} account ${credentialAccount}`
  return `${items.join(", ")}${under}${accountText}${regions.length === 0 ? "" : `, ${regions.join(", ")}`}`
}

const bedrockObjectReadEscalation = (
  intent: AwsIntent,
): { readonly model?: string; readonly guardrail?: string; readonly region?: string; readonly reason: string; readonly chipText: string } | undefined => {
  if (intent.request.signing?.service_model !== "bedrock-runtime") return undefined
  const hasUnscopedRead = intent.actions.some((a) => a.mode === "ask" && a.action === "object.read" && a.targets.bucket === undefined)
  if (!hasUnscopedRead) return undefined
  const bedrockAction = intent.actions.find((a) => isBedrockComposableAction(a.action))
  const model = bedrockAction?.targets.model?.name
  const guardrail = bedrockAction?.targets.guardrail?.name
  const region = bedrockAction?.targets.model?.region ?? bedrockAction?.targets.guardrail?.region ?? intent.request.signing.region
  const hasKind = (kind: string): boolean => intent.facts.some((f) => /^finding:\d+:/.test(f.key) && f.key.endsWith(`:${kind}`))
  const reasons: Array<string> = []
  const chipReasons: Array<string> = []
  if (hasKind("body-not-read")) {
    reasons.push("body over 64 KiB")
    chipReasons.push("Body over 64 KiB")
  }
  if (hasKind("body-may-name-s3-object")) {
    reasons.push("body mentions s3://")
    chipReasons.push("Body mentions s3://")
  }
  if (hasKind("body-not-json")) {
    reasons.push("body is not JSON")
    chipReasons.push("Body is not JSON")
  }
  const reason = reasons.length > 0 ? reasons.join(", ") : "unverified S3 reference"
  const chipText = chipReasons.length > 0 ? `${chipReasons.join("; ")} — may read an S3 object` : "May read an unknown S3 object"
  return {
    ...(model === undefined || model === "" ? {} : { model }),
    ...(guardrail === undefined || guardrail === "" ? {} : { guardrail }),
    ...(region === undefined || region === "" ? {} : { region }),
    reason,
    chipText,
  }
}

/** The approval sentence of a request or a grant: a Bedrock one names the model, region and output key on their own. */
const scopeSentence = (intent: AwsIntent, scope: AwsGrantScope): { readonly parts: Sentence; readonly scopeDetail?: string | undefined } | undefined => {
  const title = awsPresenter.approval(intent)[0]?.title
  if (title === undefined) return undefined
  if (isBedrockComposableAction(scope.action)) {
    const m = effectiveMatchers(scope)
    const model = awsAskedAction(intent)?.targets.model?.name ?? scope.targets.model?.name
    const region = scope.targets.model?.region ?? scope.targets.guardrail?.region ?? scope.targets.bucket?.region ?? intent.request.signing?.region
    const outputParts =
      scope.action === "bedrock.async_invoke"
        ? bedrockOutputParts(scope.targets.bucket?.name, scope.targets.key?.name, scope.keyPrefix)
        : []
    const chip =
      m.operationMatch === "anyAction"
        ? reachChipOf(scope.action, awsReachWords[scope.action], awsReachChips[scope.action])
        : undefined
    return {
      parts: modelSentence({
        ...(chip === undefined ? { operation: titleWords(title) } : { operation: chip.chip, joins: chip.joins }),
        model:
          m.modelMatch === "any"
            ? "any model"
            : m.modelMatch === "baseModel"
              ? `${scope.baseModel ?? ""} (any region prefix)`
              : (model ?? (scope.targets.guardrail?.name === undefined ? "no model" : `guardrail ${scope.targets.guardrail.name}`)),
        place: m.regionMatch === "any" ? "in any region" : region === undefined ? "in this region" : `in ${region}`,
        rest: [...outputParts, { kind: "word", text: " of account " }, fact(scope.account), ...factsParts(scope.action, scope.facts)],
      }),
      ...(chip?.scopeDetail === undefined ? {} : { scopeDetail: chip.scopeDetail }),
    }
  }
  const target = formatTargetsPhrase(scope.targets, scope.account, scope.keyPrefix)
  if (target === undefined) return undefined
  return {
    parts: [
      ...operationSentence({
        action: scope.action,
        operation:
          effectiveMatchers(scope).operationMatch !== "upload"
            ? titleWords(title)
            : scope.facts.createsOnly === true
              ? "create an object"
              : "upload or replace an object",
        target,
      }),
      ...factsParts(scope.action, scope.facts, "grant"),
    ],
  }
}

/** The approval sentence of a Bedrock rule, which names no operation. */
const bedrockRuleSentence = (rule: AwsRule, phrase: ReachPhrase | undefined, chipOverride: ReachChip | undefined): { readonly parts: Sentence; readonly scopeDetail?: string | undefined } => {
  const { model, baseModel, guardrail, bucket } = rule.when ?? {}
  const chip = reachChipOf(rule.action, phrase, chipOverride)
  return {
    parts: modelSentence({
      operation: chip.chip,
      joins: chip.joins,
      model:
        model ??
        (baseModel !== undefined
          ? `${baseModel} (any region prefix)`
          : guardrail !== undefined
            ? `guardrail ${guardrail}`
            : rule.action === "bedrock.invoke"
              ? "any model or guardrail"
              : "any model"),
      place: rule.region === undefined ? "in any region" : `in ${rule.region}`,
      rest: `${bucket === undefined ? "" : ` writing to bucket ${bucket}`}${rule.account === undefined ? "" : ` of account ${rule.account}`}`,
    }),
    ...(chip.scopeDetail === undefined ? {} : { scopeDetail: chip.scopeDetail }),
  }
}

const mergedMultiFacts = (asked: ReadonlyArray<AwsIntentAction>): Sentence => {
  const notes: Array<string> = []
  if (asked.some((a) => a.facts.decrypts === true)) notes.push("with decryption")
  const paramVersions = [...new Set(asked.flatMap((a) => (a.facts.parameterVersion === undefined ? [] : [a.facts.parameterVersion])))]
  if (paramVersions.length === 1 && paramVersions[0] !== undefined) notes.push(`version ${paramVersions[0]}`)
  else if (paramVersions.length > 1) notes.push(`${paramVersions.length} versions`)
  const versionIds = [...new Set(asked.flatMap((a) => (a.facts.versionId === undefined ? [] : [a.facts.versionId])))]
  const hasDelete = asked.some((a) => a.action === "object.delete" && a.facts.versionId !== undefined)
  if (versionIds.length === 1 && versionIds[0] !== undefined) notes.push(hasDelete ? `version ${versionIds[0]}, permanent` : `version ${versionIds[0]}`)
  else if (versionIds.length > 1) notes.push(hasDelete ? `${versionIds.length} versions, permanent` : `${versionIds.length} versions`)
  const stages = [...new Set(asked.flatMap((a) => (a.facts.versionStage === undefined ? [] : [a.facts.versionStage])))]
  if (stages.length === 1 && stages[0] !== undefined) notes.push(`stage ${stages[0]}`)
  if (asked.some((a) => a.facts.createsOnly === false)) notes.push("may replace")
  else if (asked.some((a) => a.facts.createsOnly === true)) notes.push("creates only")
  if (asked.some((a) => a.facts.bypassesGovernance === true)) notes.push("bypassing governance retention")
  if (asked.some((a) => a.facts.recursive === true)) notes.push("recursively")
  if (asked.some((a) => a.facts.dryRun === true)) notes.push("dry run")
  return notes.length === 0 ? [] : [{ kind: "word", text: " (" }, fact(notes.join(", ")), { kind: "word", text: ")" }]
}

const formatMultiTargets = (asked: ReadonlyArray<AwsIntentAction>, credentialAccount: string | undefined): string | undefined => {
  const byKind = new Map<AwsTargetKind, Array<{ readonly name: string; readonly account?: string | undefined; readonly region: string }>>()
  for (const act of asked) {
    for (const kind of awsTargetKinds) {
      const t = act.targets[kind]
      if (t === undefined) continue
      const list = byKind.get(kind) ?? []
      if (!list.some((existing) => existing.name === t.name && existing.account === t.account)) {
        list.push({ name: t.name, ...(t.account === undefined ? {} : { account: t.account }), region: t.region })
      }
      byKind.set(kind, list)
    }
  }
  if (byKind.size === 0) return undefined
  const buckets = byKind.get("bucket")
  const singleBucketAccount = buckets?.length === 1 ? buckets[0]?.account : undefined
  const allTargets = [...byKind.values()].flat()
  const elsewhere = credentialAccount !== undefined && allTargets.some((t) => t.account !== credentialAccount)
  const parts: Array<string> = []
  for (const kind of awsTargetKinds) {
    const list = byKind.get(kind)
    if (list === undefined || list.length === 0) continue
    if (list.length === 1 && list[0] !== undefined) {
      const only = list[0]
      const sameAsBucket = kind === "key" && buckets !== undefined && buckets.length === 1 && only.account === singleBucketAccount
      const note =
        sameAsBucket || credentialAccount === undefined || only.account === credentialAccount
          ? ""
          : only.account === undefined
            ? " (account unknown)"
            : ` of account ${only.account}`
      parts.push(`${targetKindWord(kind)} ${only.name}${note}`)
    } else {
      const names = list.map((t) => t.name)
      const shown = names.slice(0, 3).join(", ")
      const extra = names.length > 3 ? `, +${names.length - 3} more` : ""
      parts.push(`${list.length} ${pluralKindWord(kind)} (${shown}${extra})`)
    }
  }
  const regions = [...new Set(allTargets.flatMap((t) => (t.region === "" ? [] : [t.region])))]
  const accountText = credentialAccount === undefined ? "" : ` ${elsewhere ? "with the credential of" : "in"} account ${credentialAccount}`
  return `${parts.join(", ")}${accountText}${regions.length === 0 ? "" : `, ${regions.join(", ")}`}`
}

const requestSentence = (intent: AwsIntent): Sentence | undefined => {
  const title = awsPresenter.approval(intent)[0]?.title
  if (title === undefined) return undefined
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length === 0) return undefined
  const credentialAccount = intent.credential.account

  const escalation = bedrockObjectReadEscalation(intent)
  if (escalation !== undefined) {
    const subject =
      escalation.model !== undefined
        ? sentence` on ${fact(escalation.model)}`
        : escalation.guardrail !== undefined
          ? sentence` on ${fact(`guardrail ${escalation.guardrail}`)}`
          : []
    const place = escalation.region === undefined ? [] : sentence` in ${fact(escalation.region)}`
    const account = credentialAccount === undefined ? [] : sentence` of account ${fact(credentialAccount)}`
    return [
      choice("operation", titleWords(title)),
      ...subject,
      ...place,
      { kind: "word", text: " (" },
      fact(`may read an S3 object: ${escalation.reason}`),
      { kind: "word", text: ")" },
      ...account,
    ]
  }

  if (asked.length === 1 && asked[0] !== undefined) {
    const only = asked[0]
    if (isBedrockComposableAction(only.action)) {
      const model = only.targets.model?.name
      const guardrail = only.targets.guardrail?.name
      const region = only.targets.model?.region ?? only.targets.guardrail?.region ?? only.targets.bucket?.region ?? intent.request.signing?.region
      const bucket = only.targets.bucket
      const bucketNote =
        bucket === undefined || credentialAccount === undefined || bucket.account === credentialAccount
          ? ""
          : bucket.account === undefined
            ? "(bucket owner unknown)"
            : `(bucket of account ${bucket.account})`
      const outputParts =
        only.action === "bedrock.async_invoke"
          ? bedrockOutputParts(bucket?.name, only.targets.key?.name, undefined, bucketNote)
          : []
      const accountRest: Sentence = credentialAccount === undefined ? [] : [{ kind: "word", text: " of account " }, fact(credentialAccount)]
      return modelSentence({
        operation: titleWords(title),
        model: model ?? (guardrail === undefined ? "no model" : `guardrail ${guardrail}`),
        place: region === undefined || region === "" ? "in this region" : `in ${region}`,
        rest: [...outputParts, ...accountRest, ...factsParts(only.action, only.facts)],
      })
    }
    const target = formatTargetsPhrase(awsShownTargets(intent, intent.actions.indexOf(only)), credentialAccount, undefined)
    const extraFacts = factsParts(only.action, only.facts)
    if (target !== undefined) {
      return [
        ...operationSentence({
          action: only.action,
          operation: titleWords(title),
          target,
        }),
        ...extraFacts,
      ]
    }
    if (extraFacts.length > 0) {
      const region = intent.request.signing?.region
      const place =
        credentialAccount === undefined
          ? region === undefined || region === ""
            ? []
            : sentence` in ${fact(region)}`
          : sentence` in account ${fact(region === undefined || region === "" ? credentialAccount : `${credentialAccount}, ${region}`)}`
      return [choice("operation", titleWords(title)), ...place, ...extraFacts]
    }
    return undefined
  }

  // Multi-action requests (e.g. CopyObject, DeleteObjects, multi-instance TerminateInstances).
  if (intent.request.operation === "CopyObject") {
    const put = asked.find((a) => a.action === "object.put")
    const read = asked.find((a) => a.action === "object.read")
    if (put?.targets.bucket !== undefined && read?.targets.bucket !== undefined) {
      const destKey = put.targets.key === undefined ? "" : `, key ${put.targets.key.name}`
      const srcKey = read.targets.key === undefined ? "" : `, key ${read.targets.key.name}`
      const destOwnerNote =
        credentialAccount === undefined || put.targets.bucket.account === credentialAccount
          ? ""
          : put.targets.bucket.account === undefined
            ? " (account unknown)"
            : ` of account ${put.targets.bucket.account}`
      const srcOwnerNote =
        credentialAccount === undefined || read.targets.bucket.account === credentialAccount
          ? ""
          : read.targets.bucket.account === undefined
            ? " (account unknown)"
            : ` of account ${read.targets.bucket.account}`
      const elsewhere =
        credentialAccount !== undefined &&
        (put.targets.bucket.account !== credentialAccount || read.targets.bucket.account !== credentialAccount)
      const accountText = credentialAccount === undefined ? "" : ` ${elsewhere ? "with the credential of" : "in"} account ${credentialAccount}`
      const region = put.targets.bucket.region || intent.request.signing?.region || ""
      const regionText = region === "" ? "" : `, ${region}`
      const target = `bucket ${put.targets.bucket.name}${destOwnerNote}${destKey} from bucket ${read.targets.bucket.name}${srcOwnerNote}${srcKey}${accountText}${regionText}`
      return [
        ...operationSentence({ action: put.action, operation: titleWords(title), target }),
        ...mergedMultiFacts(asked),
      ]
    }
  }

  const primary = asked[0]
  const multiTarget = formatMultiTargets(asked, credentialAccount)
  const extraFacts = mergedMultiFacts(asked)
  if (primary !== undefined && multiTarget !== undefined) {
    return [
      ...operationSentence({
        action: primary.action,
        operation: titleWords(title),
        target: multiTarget,
      }),
      ...extraFacts,
    ]
  }
  if (extraFacts.length > 0) {
    return [choice("operation", titleWords(title)), ...extraFacts]
  }
  return undefined
}

/** A width's chip, cap and what its grant lets the agent do, after "may". */
const widthWords = (policy: AwsPolicy, intent: AwsIntent, action: AwsCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const scope = awsGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
  if (scope === undefined) return undefined
  const cap = awsGrantCapFor(policy, action.action, width)
  const reach = isBedrockComposableAction(action.action) ? `run ${bedrockGrantSentence(intent, scope)}` : `do ${awsGrantText(scope)}`
  const built = scopeSentence(intent, scope)
  return {
    chip: awsWidthChip(width),
    reach,
    ...(built === undefined ? {} : { parts: built.parts }),
    ...(built?.scopeDetail === undefined ? {} : { scopeDetail: built.scopeDetail }),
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
    chip: awsReachChips[action.action],
    offer: awsGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: awsActions[action.action].capReason,
    width: (width) => widthWords(policy, intent, action, width),
    preselected: undefined,
    scopeAxes: awsRuntimeAxes(policy, intent, action),
    drafts: awsStopAskingDrafts(policy, intent).map((draft) => {
      const builtDraft = isBedrockComposableAction(action.action) ? bedrockRuleSentence(draft.rule, awsReachWords[action.action], awsReachChips[action.action]) : undefined
      return {
        reach: draft.reach,
        chip: awsRuleChip(draft.rule),
        may: awsRuleReach(draft.rule),
        ...(builtDraft === undefined ? {} : { parts: builtDraft.parts }),
        ...(builtDraft?.scopeDetail === undefined ? {} : { scopeDetail: builtDraft.scopeDetail }),
        anyOf: draft.anyOf,
        highImpact: awsAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
  })
}

/**
 * Scro-verified structured target chips for AWS approvals (Bedrock, S3,
 * Secrets Manager, SSM Parameter Store, EC2), derived strictly from gate-owned
 * `awsScopeAxesForAction` descriptors. Never reads untrusted agent text or
 * free-text payload fields (D29).
 */
export const awsTargetChips = (intent: AwsIntent): ReadonlyArray<EntityChip> => {
  const escalation = bedrockObjectReadEscalation(intent)
  if (escalation !== undefined) {
    const chips: Array<EntityChip> = []
    if (escalation.model !== undefined) chips.push({ tone: "a", label: "Model", text: escalation.model })
    else if (escalation.guardrail !== undefined) chips.push({ tone: "a", label: "Guardrail", text: escalation.guardrail })
    if (escalation.region !== undefined) chips.push({ tone: "b", label: "Region", text: escalation.region })
    chips.push({ tone: "c", label: "Operation", text: intent.request.operation })
    chips.push({ tone: "warning", label: "S3 read", text: escalation.chipText })
    return chips
  }
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const primary = asked[0]
  if (primary === undefined) return []
  const axes = awsScopeAxesForAction(primary.action, { hasModel: primary.targets.model !== undefined })
  if (axes.length === 0) return []
  const slotValue = (kind: AwsTargetKind): string | undefined => {
    const names = [...new Set(asked.flatMap((a) => (a.targets[kind]?.name === undefined ? [] : [a.targets[kind].name])))]
    if (names.length === 0) return undefined
    if (names.length === 1) return names[0]
    const shown = names.slice(0, 3).join(", ")
    return names.length > 3 ? `${shown} (+${names.length - 3} more)` : shown
  }
  const region =
    awsTargetKinds.map((kind) => primary.targets[kind]?.region).find((r) => r !== undefined && r !== "") ??
    intent.request.signing?.region
  return entityChipsFromAxes(axes, {
    model: slotValue("model"),
    guardrail: slotValue("guardrail"),
    bucket: slotValue("bucket"),
    key: slotValue("key"),
    secret: slotValue("secret"),
    parameter: slotValue("parameter"),
    instance: slotValue("instance"),
    securityGroup: slotValue("securityGroup"),
    vpc: slotValue("vpc"),
    subnet: slotValue("subnet"),
    volume: slotValue("volume"),
    snapshot: slotValue("snapshot"),
    image: slotValue("image"),
    keyPair: slotValue("keyPair"),
    resource: slotValue("resource"),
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
  bindBundleScope: awsBindBundleScope,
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
        message: "AWS credential map changes (credentials) cannot be proposed via desired policy JSON. Propose a first mapping as one MapCredential edit; only the person changes or removes a mapping, on the policy page.",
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
  proposalEvidence: (input) => withAwsLookups(awsProposalEvidence(input)),
  proposalReach: awsProposalReach,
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
