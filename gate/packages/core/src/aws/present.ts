/**
 * The AWS gate's presenter (`gate/docs/design/aws-gate.md` §4, "What each
 * approval shows"; 5b step 8): labels and order for what the vault page
 * shows of an AWS approval and grant choice, as JSON Pointers into the
 * signed intent, under render model version 1. The page shows every leaf no
 * item names under "Also signed", so the vault page needs no AWS code.
 *
 * Also the grant offer (§6, "What the vault page shows") and the approval's
 * unsigned context: each finding as a `danger` line, the line that says the
 * agent was not held, and why no grant is offered.
 */
import { Result } from "effect"
import { utf8 } from "../digest"
import type { GatePresenter, GateTypes, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { policyRedactedContext, policyRedactedItem, truncatedContext, truncatedItem, unshownContext, unshownItem } from "../unshown"
import {
  approvalTitle,
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  offerWithChoiceCaps,
  operationWords,
  pointerToken,
  renderBounds,
  requestBodyItem,
  type Tone,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { awsActions } from "./actions"
import { isBedrockComposableAction } from "./bedrock"
import type { AwsTargetKind } from "./classify"
import type { AwsResolver } from "./lookup"
import type { AwsPolicyEdit } from "./proposal"
import {
  type AwsGrant,
  type AwsGrantScope,
  type AwsGrantScopeTargets,
  awsGrantScopeOf,
  awsGrantWidthIssue,
  type AwsGrantWidth,
  AwsGrantWidth as AwsGrantWidthSchema,
  effectiveMatchers,
  offeredAwsGrantWidths,
} from "./grant"
import { type AwsIntent, type AwsIntentAction, type AwsIntentCredential, awsIntentCallAction } from "./intent"
import { awsPolicyChange } from "./policy-diff"
import { type AwsCallAction, type AwsPolicy, type AwsRule, type AwsTargetKey, awsGrantCapFor, awsTargetKinds, bucketOwnerKey } from "./policy"
import type { AwsSignedAction } from "./recheck"

/** The types the AWS gate module is built on: its lookups go through `AwsResolver` (§8). */
export interface AwsGateTypes extends GateTypes {
  readonly targetKey: AwsTargetKey
  readonly classified: AwsCallAction
  readonly signed: AwsSignedAction
  readonly rule: AwsRule
  readonly policy: AwsPolicy
  readonly credential: AwsIntentCredential
  readonly intent: AwsIntent
  readonly grantScope: AwsGrantScope
  readonly grant: AwsGrant
  readonly edit: AwsPolicyEdit
  readonly lookups: AwsResolver
}

const label = (text: string) => boundText(text, renderBounds.label)

/** What the page calls each target kind. */
export const awsTargetLabels: Readonly<Record<AwsTargetKind, string>> = {
  bucket: "Bucket",
  command: "Command",
  destination: "Destination",
  document: "SSM document",
  group: "IAM group",
  guardrail: "Guardrail",
  image: "Image",
  instance: "Instance",
  job: "Job",
  key: "Object key",
  keyPair: "Key pair",
  logGroup: "Log group",
  model: "Model",
  parameter: "Parameter",
  policy: "IAM policy",
  provider: "Identity provider",
  resource: "Resource",
  role: "IAM role",
  secret: "Secret",
  securityGroup: "Security group",
  setting: "Service setting",
  snapshot: "Snapshot",
  subnet: "Subnet",
  user: "IAM user",
  volume: "Volume",
  vpc: "VPC",
  window: "Maintenance window",
}

/** Each member of an action's facts, as the hero shows it; `selectorKinds` shows each kind. */
const actionFactLabels: Readonly<Record<keyof AwsIntentAction["facts"], string>> = {
  createsOnly: "Creates only (If-None-Match: *)",
  unplacedRole: "Passed role scro cannot read, at",
  bypassesGovernance: "Bypasses governance retention",
  decrypts: "Decrypts (WithDecryption)",
  versionId: "Version",
  versionStage: "Version stage",
  recursive: "Every level under the path (Recursive)",
  parameterFilters: "Parameter filter",
  parameterVersion: "Parameter version or label",
  selectorKinds: "Also picked by a selector, unnamed",
  dryRun: "Dry run (permission check only)",
  settings: "Same setting",
}

const scalarFacts = ["createsOnly", "unplacedRole", "bypassesGovernance", "decrypts", "versionId", "versionStage", "recursive", "parameterVersion", "dryRun"] as const

const targetItems = (base: string, targets: AwsGrantScopeTargets, prefix: string): ReadonlyArray<ViewItem> =>
  awsTargetKinds.flatMap((kind): ReadonlyArray<ViewItem> => {
    const target = targets[kind]
    if (target === undefined) return []
    const at = `${base}/${pointerToken(kind)}`
    const name = awsTargetLabels[kind]
    return [
      ...(target.name === undefined ? [] : [{ ref: `${at}/name`, label: label(`${prefix}${name}`), style: "agent" } satisfies ViewItem]),
      ...(target.arn === undefined ? [] : [{ ref: `${at}/arn`, label: label(`${prefix}${name} ARN`), style: "agent" } satisfies ViewItem]),
      ...(target.account === undefined ? [] : [{ ref: `${at}/account`, label: label(`${prefix}${name} account`), style: "code" } satisfies ViewItem]),
      ...(target.region === undefined ? [] : [{ ref: `${at}/region`, label: label(`${prefix}${name} region`), style: "code" } satisfies ViewItem]),
    ]
  })

/** An action's facts at `base`, as an intent signs them and a grant keeps them. */
const actionFactItems = (base: string, facts: AwsIntentAction["facts"], prefix: string): ReadonlyArray<ViewItem> => [
  ...scalarFacts.flatMap((key): ReadonlyArray<ViewItem> =>
    facts[key] === undefined ? [] : [{ ref: `${base}/${key}`, label: label(`${prefix}${actionFactLabels[key]}`), style: "code" }],
  ),
  ...(facts.parameterFilters ?? []).map(
    (_, j): ViewItem => ({ ref: `${base}/parameterFilters/${j}`, label: label(`${prefix}${actionFactLabels.parameterFilters}`), style: "code" }),
  ),
  ...(facts.selectorKinds ?? []).map(
    (_, j): ViewItem => ({ ref: `${base}/selectorKinds/${j}`, label: label(`${prefix}${actionFactLabels.selectorKinds}`), style: "code" }),
  ),
]

/** The action at `/actions/{i}`: its name, operation, mode, targets and facts. */
const actionItems = (i: number, action: AwsIntentAction, prefix: string): ReadonlyArray<ViewItem> => [
  { ref: `/actions/${i}/action`, label: label(`${prefix}Action`), style: "code" },
  ...(action.operation === undefined ? [] : [{ ref: `/actions/${i}/operation`, label: label(`${prefix}Operation`), style: "code" } satisfies ViewItem]),
  { ref: `/actions/${i}/mode`, label: label(`${prefix}Mode`), style: "code" },
  ...targetItems(`/actions/${i}/targets`, action.targets, prefix),
  ...actionFactItems(`/actions/${i}/facts`, action.facts, prefix),
]

const factItems = (intent: AwsIntent, keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
  intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> =>
    keep(f.key)
      ? [
          {
            ref: `/facts/${i}/value`,
            label: label(f.label),
            style: f.key.startsWith("llm:") || f.key.startsWith("member:") || f.key.startsWith("document:") ? "agent" : f.code ? "code" : "plain",
          },
        ]
      : [],
  )

/** Keeps sections within the item bound, in order: what does not fit shows under "Also signed". */
const withinBounds = (sections: ReadonlyArray<ViewSection>): ReadonlyArray<ViewSection> => {
  let budget = renderBounds.items
  const kept: Array<ViewSection> = []
  for (const section of sections.slice(0, renderBounds.sections)) {
    const items = section.items.slice(0, budget)
    budget -= items.length
    if (items.length > 0) kept.push({ title: section.title, items })
  }
  return kept
}

const isFinding = (key: string) => key.startsWith("finding:") || key.startsWith("loophole:")
/** A bucket owner check, which shows with the action, not among the policy documents. */
const isOwnerCheck = (key: string) => key.startsWith("lookup:") && key.endsWith(`:${bucketOwnerKey}`)
const isCarried = (key: string) =>
  key.startsWith("llm:") || key.startsWith("member:") || key.startsWith("document:") || key.startsWith("secret:")

/**
 * The approval's view (§4), titled with the SDK operation in operation words:
 * the action that needs approval, its targets and account, the operation,
 * its IAM actions, the region and the credential;
 * what scro found, with the loophole warnings a finding triggers; the policy
 * documents; what the request carries, secret members by byte length only;
 * the other actions; the request, with the agent's `user-agent` and the
 * body HMAC.
 */
const approval = (intent: AwsIntent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const others = intent.actions.flatMap((action, i) => (i === hero ? [] : actionItems(i, action, `${action.action}: `)))
  return withinBounds([
    {
      title: heroAction === undefined ? "AWS request" : approvalTitle(operationWords(intent.request.operation), awsActions[heroAction.action].description),
      items: [
        ...unshownItem(intent.facts),
        ...policyRedactedItem(intent.facts),
        ...truncatedItem(intent.facts),
        ...(heroAction === undefined ? [] : actionItems(hero, heroAction, "")),
        ...intent.documents.flatMap((d, i): ReadonlyArray<ViewItem> =>
          isOwnerCheck(d.key) ? [{ ref: `/documents/${i}/document`, label: label(d.label), style: "code" }] : [],
        ),
        { ref: "/request/operation", label: "SDK operation", style: "code" },
        ...factItems(intent, (key) => key === "aws:iam-actions"),
        ...(intent.request.signing === null
          ? []
          : [
              { ref: "/request/signing/region", label: "Region", style: "code" } satisfies ViewItem,
              { ref: "/request/signing/service_model", label: "Service model", style: "code" } satisfies ViewItem,
              { ref: "/request/signing/service", label: "Signing name", style: "code" } satisfies ViewItem,
            ]),
        { ref: "/credential/id", label: "AWS credential", style: "code" },
        ...(intent.credential.account === undefined ? [] : [{ ref: "/credential/account", label: "Credential's account", style: "code" } satisfies ViewItem]),
        ...(intent.credential.stamp === undefined ? [] : [{ ref: "/credential/stamp", label: "Credential stamp", style: "code" } satisfies ViewItem]),
      ],
    },
    { title: "What scro found in the request", items: factItems(intent, isFinding) },
    {
      title: "Policy documents",
      items: intent.documents.flatMap((d, i): ReadonlyArray<ViewItem> =>
        isOwnerCheck(d.key) ? [] : [{ ref: `/documents/${i}/document`, label: label(d.label), style: "document" }],
      ),
    },
    { title: "What the request carries", items: factItems(intent, isCarried) },
    { title: "Other actions in this request", items: others },
    {
      title: "Request",
      items: [
        { ref: "/agentId", label: agentIdLabel(intent), style: "code" },
        ...(intent.request.userAgent === undefined
          ? []
          : [{ ref: "/request/userAgent", label: "User agent, which the agent sets", style: "agent" } satisfies ViewItem]),
        { ref: "/request/method", label: "Method", style: "code" },
        { ref: "/request/sentUrl", label: "URL as sent", style: "code" },
        { ref: "/request/url", label: "URL scro classified", style: "code" },
        requestBodyItem(intent.request),
        { ref: "/request/bodyTruncated", label: "Body cut at 64 KiB", style: "plain" },
      ],
    },
  ])
}

const isWidth = (width: string): width is AwsGrantWidth => AwsGrantWidthSchema.literals.some((w) => w === width)

/** Signed grant sentence for AWS Bedrock scopes: names operation, model, region and account verbatim (Q1). */
export const bedrockGrantSentence = (intent: AwsIntent, scope: AwsGrantScope): string => {
  const m = effectiveMatchers(scope)
  const opText = m.operationMatch === "anyAction" ? `any ${scope.action} op` : `${scope.operation} (${scope.action})`
  const modelName = intent.actions.find((a) => a.mode === "ask")?.targets.model?.name ?? scope.targets.model?.name
  const guardrailName = scope.targets.guardrail?.name
  const targetText =
    m.modelMatch === "any"
      ? "any model"
      : m.modelMatch === "baseModel"
        ? `${scope.baseModel ?? ""} (any region prefix)`
        : modelName !== undefined
          ? modelName
          : guardrailName !== undefined
            ? `guardrail ${guardrailName}`
            : "no target"
  const bucketText =
    scope.action === "bedrock.async_invoke" && scope.targets.bucket?.name !== undefined
      ? scope.keyPrefix !== undefined
        ? ` to s3://${scope.targets.bucket.name}/${scope.keyPrefix}`
        : scope.targets.key?.name !== undefined
          ? ` to s3://${scope.targets.bucket.name}/${scope.targets.key.name}`
          : ` to bucket ${scope.targets.bucket.name}`
      : ""
  const regionName =
    scope.targets.model?.region ??
    scope.targets.guardrail?.region ??
    scope.targets.bucket?.region ??
    intent.request.signing?.region ??
    ""
  const regionText = m.regionMatch === "any" ? "in any region" : `in ${regionName}`
  return `${opText} on ${targetText}${bucketText} ${regionText} of account ${scope.account}`
}

/**
 * One grant choice. `exact` keeps this operation on these targets; widened
 * widths (`keyPrefix` and composable Bedrock widths) carry tone `warning` and
 * state every widened axis verbatim in their label (§6, Q1).
 */
const grant = (intent: AwsIntent, width: string, scope: AwsGrantScope): GrantPresentation => {
  const prefix = scope.keyPrefix
  const m = effectiveMatchers(scope)
  const isBedrock = isBedrockComposableAction(scope.action)
  const upload = m.operationMatch === "upload"
  const createsOnly = scope.facts.createsOnly === true
  const shown: { readonly label: string; readonly tone: Tone } =
    width === "keyPrefix" && prefix !== undefined
      ? {
          label: label(`${!upload ? "Any key" : createsOnly ? "Create any new key" : "Upload or replace any key"} under s3://${scope.targets.bucket?.name ?? ""}/${prefix} in bucket owner account ${scope.account}`),
          tone: "warning",
        }
      : isBedrock && isWidth(width)
        ? {
            label: label(bedrockGrantSentence(intent, scope)),
            tone: width === "exact" ? "info" : "warning",
          }
        : width === "exact"
          ? {
              label: upload
                ? createsOnly
                  ? "Create this object, never replace it"
                  : "Upload or replace this object, in one call or in parts"
                : scope.facts.settings === undefined
                  ? "This operation on these targets only"
                  : "This operation with the same settings only",
              tone: "info",
            }
          : { label: label(isWidth(width) ? width : `Width ${width}`), tone: "danger" }
  return {
    label: shown.label,
    tone: shown.tone,
    items: [
      { ref: "/action", label: "Action", style: "code" },
      { ref: "/operation", label: "SDK operation", style: "code" },
      ...(scope.operationMatch === undefined ? [] : [{ ref: "/operationMatch", label: "Operation match", style: "code" } satisfies ViewItem]),
      ...(scope.modelMatch === undefined ? [] : [{ ref: "/modelMatch", label: "Model match", style: "code" } satisfies ViewItem]),
      ...(scope.baseModel === undefined ? [] : [{ ref: "/baseModel", label: "Base model", style: "code" } satisfies ViewItem]),
      ...(scope.regionMatch === undefined ? [] : [{ ref: "/regionMatch", label: "Region match", style: "code" } satisfies ViewItem]),
      { ref: "/agentId", label: agentIdLabel(intent), style: "code" },
      { ref: "/account", label: "Credential's account, which every bucket owner must be", style: "code" },
      ...(scope.credential === undefined
        ? []
        : [
            { ref: "/credential/id", label: "AWS credential", style: "code" } satisfies ViewItem,
            { ref: "/credential/stamp", label: "Credential stamp", style: "code" } satisfies ViewItem,
          ]),
      { ref: "/width", label: "Width", style: "code" },
      ...(prefix === undefined ? [] : [{ ref: "/keyPrefix", label: "Any key under", style: "code" } satisfies ViewItem]),
      ...targetItems("/targets", scope.targets, ""),
      ...(awsTargetKinds.some((k) => scope.targets[k] !== undefined) || m.modelMatch === "any" || m.modelMatch === "baseModel"
        ? []
        : [{ ref: "/targets", label: "Targets", style: "plain" } satisfies ViewItem]),
      ...actionFactItems("/facts", scope.facts, "Each call: "),
      ...(scope.facts.settings ?? []).map((_, j): ViewItem => ({ ref: `/facts/settings/${j}`, label: actionFactLabels.settings, style: "agent" })),
      { ref: "/limit/minutes", label: "Minutes", style: "plain" },
      { ref: "/limit/uses", label: "Uses", style: "plain" },
    ],
  }
}

export const awsPresenter: GatePresenter<AwsGateTypes> = {
  approval,
  grant,
  policyChange: awsPolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it, with its index; `undefined` unless exactly one asks. */
export const awsAskedAction = (intent: AwsIntent): AwsCallAction | undefined => {
  const asked = intent.actions.flatMap((a, i) => (a.mode === "ask" ? [i] : []))
  const [only] = asked
  return asked.length === 1 && only !== undefined ? awsIntentCallAction(intent, only) : undefined
}

/**
 * The grant offer of an AWS approval's render model (`vault-relay.md` §3,
 * §5.2): the widths the policy in force lets the person grant for the one
 * `ask` action, `exact` first, each with its scope at no limit; `null` when
 * it allows none.
 */
export const awsGrantOffer = (policy: AwsPolicy, intent: AwsIntent): GrantOffer | null => {
  const action = awsAskedAction(intent)
  if (action === undefined) return null
  if (awsGrantCapFor(policy, action.action) === "none") return null
  const choices = offeredAwsGrantWidths(policy, action).flatMap((width) => {
    const widthCap = awsGrantCapFor(policy, action.action, width)
    if (widthCap === "none") return []
    const scope = awsGrantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text) || utf8(text.success).length > renderBounds.grantScope) return []
    const shown = grant(intent, width, scope)
    if (shown.items.length > renderBounds.choiceItems) return []
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap: widthCap }]
  })
  return offerWithChoiceCaps({ action: action.action, choices, group: grantOfferGroup(intent.instanceId) })
}

/** Why the policy offers no grant for the intent's `ask` actions; `undefined` when it offers one or none ask. */
export const awsNoGrantReason = (policy: AwsPolicy, intent: AwsIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = awsAskedAction(intent)
  if (action === undefined) return undefined
  if (awsGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return awsGrantWidthIssue(action, "exact")
}

/**
 * The AWS lines of an approval's unsigned context, before the generic ones:
 * each finding as a `danger` line beside its signed fact; that the agent was
 * told to run the request again, since an AWS ask never holds; and why no
 * grant is offered.
 */
export const awsApprovalContext = (policy: AwsPolicy, intent: AwsIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const findings = intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [contextLine(f.label, f.value, "danger")] : []))
  const reason = offer === null ? awsNoGrantReason(policy, intent) : undefined
  return [
    ...unshownContext(intent.facts),
    ...policyRedactedContext(intent.facts),
    ...truncatedContext(intent.facts),
    ...findings,
    contextLine("Not waiting", "The agent was told to run the request again once you approve it. Approving lets one run through within 15 minutes.", "info"),
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}
