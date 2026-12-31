/**
 * The Cloudflare gate's presenter (`docs/design/cloudflare.md` §8.7):
 * labels and order for what the vault page shows of a Cloudflare approval
 * and grant choice, as JSON Pointers into the signed intent, under render
 * model version 1. The page shows every leaf no item names under "Also
 * signed", so the vault page needs no Cloudflare code (C15).
 *
 * Also the grant offer and the approval's unsigned context: each finding as
 * a `danger` line and why no grant is offered. A deploy's approval
 * page opens with `anyOperation` on that one Worker picked at the row's cap,
 * and a D1 export's or import's with `exact`, since their reruns and polls
 * differ in a body a retry never matches (§8.7).
 */
import { Result } from "effect"
import type { GatePresenter, GateTypes, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { truncatedContext, truncatedItem, unshownContext, unshownItem, unshownKey, wholeBody } from "../unshown"
import {
  approvalTitle,
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  offerWithChoiceCaps,
  operationWords,
  renderBounds,
  requestBodyItem,
  type Tone,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { quoteSuppliedText } from "../intent-schema"
import { anyOperation, anySentence, modelSentence, namedTarget, sentenceLabel, sentenceVerbs } from "../sentence"
import { teardownWidth } from "../teardown"
import { cloudflareActions } from "./actions"
import { type CloudflareBinding, cloudflareSecretBindingTypes, cloudflareStoreBindingTypes } from "./classify"
import { type CloudflareGrant, cloudflareGrantIssue, type CloudflareGrantScope, cloudflareGrantScopeOf, type CloudflareGrantWidth, cloudflareGrantWidthsFor, cloudflareTeardownMode, cloudflareWidthCapFor } from "./grant"
import { cloudflareBindingTypeLabel, cloudflareD1NameFactKey, type CloudflareIntent, type CloudflareIntentAction, cloudflareIntentAction } from "./intent"
import type { CloudflareActionName } from "./actions"
import type { CloudflareCallAction, CloudflareResolver } from "./lookup"
import { type CloudflareCredential, cloudflareGrantCapFor, type CloudflarePolicy, type CloudflareRule, type CloudflareTargetKey } from "./policy"
import { cloudflarePolicyChange } from "./policy-diff"
import type { CloudflarePolicyEdit } from "./proposal"
import { cloudflareReachPhrase, cloudflareTargetNames, cloudflareZoneReachPhrase, severalWorkersTarget } from "./reach-words"
import { type CloudflareSignedAction, unknownText } from "./recheck"
import { isCloudflareWorkerPrefix } from "./workers"
import { isCloudflareZoneWidth, zoneWidthTarget } from "./zone-widths"

/** The types the Cloudflare gate module is built on: its lookups go through `CloudflareResolver` (§8.4). */
export interface CloudflareGateTypes extends GateTypes {
  readonly targetKey: CloudflareTargetKey
  readonly classified: CloudflareCallAction
  readonly signed: CloudflareSignedAction
  readonly rule: CloudflareRule
  readonly policy: CloudflarePolicy
  readonly credential: CloudflareCredential
  readonly intent: CloudflareIntent
  readonly grantScope: CloudflareGrantScope
  readonly grant: CloudflareGrant
  readonly edit: CloudflarePolicyEdit
  readonly lookups: CloudflareResolver
}

const label = (text: string) => boundText(text, renderBounds.label)

const code = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "code" })

const supplied = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "agent" })

const recordItems = (base: string, record: NonNullable<CloudflareIntentAction["record"]>, prefix: string, item: typeof code): ReadonlyArray<ViewItem> => [
  ...(record.id === undefined ? [] : [code(`${base}/id`, `${prefix}id`)]),
  ...(record.name === undefined ? [] : [item(`${base}/name`, `${prefix}name`)]),
  ...(record.type === undefined ? [] : [item(`${base}/type`, `${prefix}type`)]),
  ...(record.content === undefined ? [] : [item(`${base}/content`, `${prefix}content`)]),
  ...(record.proxied === undefined ? [] : [{ ref: `${base}/proxied`, label: label(`${prefix}proxied`), style: "plain" } satisfies ViewItem]),
]

const actionItems = (i: number, a: CloudflareIntentAction, prefix: string, d1NameFactIndex?: number): ReadonlyArray<ViewItem> => {
  const at = `/actions/${i}`
  return [
    code(`${at}/action`, `${prefix}Action`),
    ...(a.operation === undefined ? [] : [code(`${at}/operation`, `${prefix}Operation`)]),
    code(`${at}/mode`, `${prefix}Mode`),
    ...(a.zone === undefined ? [] : a.zoneId === undefined
      ? [supplied(`${at}/zone`, `${prefix}Zone from the request`)]
      : [code(`${at}/zone`, `${prefix}Zone from Cloudflare`)]),
    ...(a.zoneId === undefined ? [] : [code(`${at}/zoneId`, `${prefix}Zone id`)]),
    ...(a.account === undefined ? [] : [code(`${at}/account`, `${prefix}Account`)]),
    ...(a.resource === undefined || a.resource === "" ? [] : [code(`${at}/resource`, `${prefix}Resource`)]),
    ...(d1NameFactIndex === undefined || d1NameFactIndex < 0 ? [] : [code(`/facts/${d1NameFactIndex}/value`, `${prefix}Name from Cloudflare`)]),
    ...(a.object === undefined ? [] : [supplied(`${at}/object`, `${prefix}Object key`)]),
    ...(a.upload === undefined ? [] : [supplied(`${at}/upload`, `${prefix}Upload id`)]),
    ...(a.key === undefined ? [] : [supplied(`${at}/key`, `${prefix}KV key`)]),
    ...(a.keys === undefined ? [] : [{ ref: `${at}/keys`, label: label(`${prefix}KV keys: how many, and the first ten`), style: "document" } satisfies ViewItem]),
    ...(a.record === undefined ? [] : recordItems(`${at}/record`, a.record, `${prefix}Record after: `, supplied)),
    ...(a.before === undefined ? [] : recordItems(`${at}/before`, a.before, `${prefix}Current record from Cloudflare: `, code)),
    ...(a.worker === undefined
      ? []
      : [
          { ref: `${at}/worker`, label: label(`${prefix}Worker code: bindings, what it keeps of the live Worker, deleted classes`), style: "document" } satisfies ViewItem,
        ]),
    ...(a.kept === undefined ? [] : [{ ref: `${at}/kept`, label: label(`${prefix}Live bindings the code keeps`), style: "document" } satisfies ViewItem]),
    ...a.unknown.map((_, j): ViewItem => code(`${at}/unknown/${j}`, `${prefix}Named in a part scro could not read`)),
  ]
}

const isPreview = (key: string) => key.startsWith("cloudflare:preview:")

const factItems = (intent: CloudflareIntent, keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
  intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> =>
    keep(f.key) ? [{ ref: `/facts/${i}/value`, label: label(f.label), style: isPreview(f.key) ? "agent" : f.code ? "code" : "plain" }] : [],
  )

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

/**
 * The approval's view: the action that needs approval, its zone, resource,
 * record before and after and Worker code, the operation and the
 * credential; what scro found; the other actions; the request.
 */
/** Concise verb-first titles for common Cloudflare operations whose OpenAPI slug is opaque or noisy. */
const cloudflareExactTitles: Readonly<Record<string, string>> = {
  "zones-post": "Create zone",
  "zones-0-get": "Get zone",
  "zones-0-patch": "Update zone",
  "zones-0-delete": "Delete zone",
  "zones-0-hold-post": "Create zone hold",
  "zones-0-hold-patch": "Update zone hold",
  "zones-0-hold-delete": "Delete zone hold",
  "zone-purge": "Purge cache",
  "zone-purge-delete": "Purge cache",
  "zone-environment-purge": "Purge environment cache",
  "zone-environment-purge-delete": "Purge environment cache",
  graphql: "Query GraphQL analytics",
  "edge-preview-session": "Start Worker preview session",
  "zone-edge-preview-session": "Start Worker preview session",
  "edge-preview-upload": "Upload Worker preview",
  "script-routes-put": "Update Worker routes",
  "script-domains-changeset": "Update Worker custom domains",
  "script-domains-records-put": "Update Worker custom domains",
  "domains-records-delete": "Delete Worker custom domain",
  "service-delete": "Delete Worker",
  "d1-query-database": "Query D1 database",
  "d1-raw-database-query": "Query D1 database",
  "d1-create-database": "Create D1 database",
  "d1-update-database": "Update D1 database",
  "d1-update-partial-database": "Update D1 database",
  "d1-delete-database": "Delete D1 database",
  "d1-export-database": "Export D1 database",
  "d1-import-database": "Import D1 database",
  "r2-put-object": "Put R2 object",
  "r2-delete-object": "Delete R2 object",
  "r2-s3-put-object": "Create R2 object",
  "r2-s3-create-multipart-upload": "Start R2 upload",
  "r2-s3-upload-part": "Upload R2 part",
  "r2-s3-complete-multipart-upload": "Complete R2 upload",
  "r2-s3-abort-multipart-upload": "Abort R2 upload",
  "r2-create-bucket": "Create R2 bucket",
  "r2-create-bucket-by-name": "Create R2 bucket",
  "r2-patch-bucket": "Update R2 bucket",
  "r2-delete-bucket": "Delete R2 bucket",
  "r2-put-bucket-lifecycle-configuration": "Update R2 lifecycle rules",
  "r2-put-bucket-public-policy": "Update R2 public access",
  "workers-kv-namespace-write-key-value-pair-with-metadata": "Write KV key",
  "workers-kv-namespace-write-multiple-key-value-pairs": "Write KV keys",
  "workers-kv-namespace-delete-key-value-pair": "Delete KV key",
  "workers-kv-namespace-delete-multiple-key-value-pairs": "Delete KV keys",
  "workers-kv-namespace-delete-multiple-key-value-pairs-deprecated": "Delete KV keys",
  "workers-kv-namespace-read-key-value-pair": "Read KV key",
  "workers-kv-namespace-get-multiple-key-value-pairs": "Read KV keys",
  "workers-kv-namespace-read-the-metadata-for-a-key": "Read KV key metadata",
  "workers-kv-namespace-create-a-namespace": "Create KV namespace",
  "workers-kv-namespace-rename-a-namespace": "Rename KV namespace",
  "workers-kv-namespace-remove-a-namespace": "Delete KV namespace",
  "post-zones-zone_id-logpush-jobs": "Create Logpush job",
  "put-zones-zone_id-logpush-jobs-job_id": "Update Logpush job",
  "delete-zones-zone_id-logpush-jobs-job_id": "Delete Logpush job",
  "post-accounts-account_id-logpush-jobs": "Create Logpush job",
  "put-accounts-account_id-logpush-jobs-job_id": "Update Logpush job",
  "delete-accounts-account_id-logpush-jobs-job_id": "Delete Logpush job",
  "put-zones-zone_id-activation_check": "Trigger zone activation check",
  "dns-records-for-a-zone-create-dns-record": "Create DNS record",
  "dns-records-for-a-zone-update-dns-record": "Update DNS record",
  "dns-records-for-a-zone-patch-dns-record": "Update DNS record",
  "dns-records-for-a-zone-delete-dns-record": "Delete DNS record",
  "dns-records-for-a-zone-batch-dns-records": "Batch DNS records",
  "dns-records-for-a-zone-import-dns-records": "Import DNS records",
  "dns-records-for-a-zone-scan-dns-records": "Scan DNS records",
  "email-routing-routing-rules-create-routing-rule": "Create email routing rule",
  "email-routing-routing-rules-update-routing-rule": "Update email routing rule",
  "email-routing-routing-rules-delete-routing-rule": "Delete email routing rule",
  "email-routing-routing-rules-update-catch-all-rule": "Update email catch-all rule",
  "worker-put-script-secret": "Put Worker script secret",
  "worker-delete-script-secret": "Delete Worker script secret",
  "access-applications-add-an-application": "Add Access application",
  "access-applications-update-an-access-application": "Update Access application",
  "access-applications-delete-an-access-application": "Delete Access application",
}

const crudVerbs: ReadonlySet<string> = new Set([
  "add",
  "create",
  "delete",
  "edit",
  "get",
  "list",
  "patch",
  "post",
  "put",
  "read",
  "remove",
  "replace",
  "set",
  "update",
  "upload",
  "write",
])

const actionVerbs: ReadonlySet<string> = new Set([
  ...crudVerbs,
  "apply",
  "archive",
  "assign",
  "attach",
  "authorize",
  "cancel",
  "change",
  "clear",
  "close",
  "commit",
  "complete",
  "configure",
  "confirm",
  "convert",
  "copy",
  "deactivate",
  "deploy",
  "deregister",
  "destroy",
  "detach",
  "disable",
  "disconnect",
  "dismiss",
  "download",
  "enable",
  "execute",
  "expire",
  "export",
  "fetch",
  "fork",
  "generate",
  "import",
  "insert",
  "install",
  "invalidate",
  "invite",
  "invoke",
  "issue",
  "link",
  "lock",
  "merge",
  "mint",
  "modify",
  "move",
  "open",
  "pause",
  "publish",
  "purchase",
  "purge",
  "push",
  "query",
  "reboot",
  "rebuild",
  "register",
  "reject",
  "release",
  "rename",
  "renew",
  "reopen",
  "request",
  "rerun",
  "reset",
  "resize",
  "resolve",
  "restart",
  "restore",
  "resume",
  "retry",
  "revoke",
  "rotate",
  "run",
  "scale",
  "schedule",
  "search",
  "send",
  "start",
  "stop",
  "submit",
  "subscribe",
  "suspend",
  "swap",
  "sync",
  "terminate",
  "transfer",
  "trigger",
  "unarchive",
  "unassign",
  "undelete",
  "undeploy",
  "uninstall",
  "unlink",
  "unlock",
  "unpublish",
  "unsubscribe",
  "upgrade",
  "validate",
  "verify",
])

const httpVerbs: ReadonlySet<string> = new Set(["get", "post", "put", "patch", "delete"])

const capitalize = (text: string): string => (text === "" ? "" : `${text.charAt(0).toUpperCase()}${text.slice(1)}`)

const keepAcronymLower = (word: string): string => (word.length > 1 && word === word.toUpperCase() ? word : word.toLowerCase())

/**
 * An operation id's operation words: strips `scro:`, OpenAPI path-param
 * boilerplate (`zone_id`, `account_id`, `V4AccountsByAccount_id`) and
 * redundant tag prefixes so common operations read as concise verb-first titles.
 */
export const cloudflareOperationWords = (operationId: string): string => {
  const bare = operationId.replace(/^scro:/, "")
  const exact = Object.hasOwn(cloudflareExactTitles, bare) ? cloudflareExactTitles[bare] : undefined
  if (exact !== undefined) return exact
  const brapi = /^brapi-(get|post|put|patch|delete)_(.+?)(?:-browser-rendering-deprecated)?$/i.exec(bare)
  if (brapi !== null) {
    const [, method = "", rest = ""] = brapi
    const restWords = operationWords(rest).split(" ").filter((w) => w !== "")
    const [firstWord = "", ...tail] = restWords
    const firstLow = firstWord.toLowerCase()
    if (actionVerbs.has(firstLow) && sentenceVerbs.has(firstLow)) {
      return capitalize([firstLow, "browser", ...tail.map(keepAcronymLower)].join(" "))
    }
    const methodLow = method.toLowerCase()
    const verb = methodLow === "delete" ? "delete" : methodLow === "get" ? "get" : "post"
    return capitalize([verb, "browser", ...restWords.map(keepAcronymLower)].join(" "))
  }
  const cleaned = bare
    .replace(/-\(-?deprecated\)?-?/gi, "-")
    .replace(/-browser-rendering-deprecated$/i, "")
    .replace(/-deprecated$/i, "")
    .replace(/(?:^|[-_])v4(?=[-_A-Z])/gi, "")
    .replace(/V4(?=(?:Accounts|Zones))/g, "")
    .replace(/(?:^|[-_])(?:accounts|zones)[-_](?:by[-_])?(?:account|zone)[-_]?id(?=$|[-_A-Z])/gi, "")
    .replace(/(?:Accounts|Zones)(?:By)?(?:Account|Zone)_?Id/gi, "")
    .replace(/(?:^|[-_])(?:by[-_])?(?:account|zone)[-_]id(?=$|[-_])/gi, "")
    .replace(/(?:By)?(?:Account|Zone)_?Id/gi, "")
    .replace(/[-_](?:by[-_])?(?:job|rule|logo|stream|dataset|ray|query|domain|record|zone|account)_id(?=$|[-_])/gi, "")
    .replace(/(?:By)?(?:Logo|Stream|Query|Domain|Job|Rule)_?Id(?=$|[A-Z])/gi, "")
  const rawWords = operationWords(cleaned).split(" ").filter((w) => w !== "")
  const words: Array<string> = []
  for (const w of rawWords) {
    const prev = words.at(-1)
    if (prev === undefined || prev.toLowerCase() !== w.toLowerCase()) words.push(w)
  }
  const [head] = words
  if (head === undefined) return operationWords(bare)
  const firstLow = head.toLowerCase()
  if (sentenceVerbs.has(firstLow)) {
    const second = words[1]
    if (httpVerbs.has(firstLow) && second !== undefined && words.length > 2 && actionVerbs.has(second.toLowerCase())) {
      return capitalize(words.slice(1).join(" "))
    }
    return capitalize(words.join(" "))
  }
  let verbIdx = words.findIndex((w, i) => i > 0 && actionVerbs.has(w.toLowerCase()) && sentenceVerbs.has(w.toLowerCase()))
  if (verbIdx > 0) {
    const nextWord = words[verbIdx + 1]
    if (nextWord !== undefined && crudVerbs.has(nextWord.toLowerCase()) && sentenceVerbs.has(nextWord.toLowerCase())) {
      verbIdx += 1
    }
    const verb = (words[verbIdx] ?? "").toLowerCase()
    const rest = words.slice(verbIdx + 1)
    if (rest.length === 0) {
      const prefix = words
        .slice(0, verbIdx)
        .filter((w, i) => !(i === 0 && (w.toLowerCase() === "accounts" || w.toLowerCase() === "zones")) && w !== "0")
      return capitalize((prefix.length === 0 ? [verb] : [verb, ...prefix.map(keepAcronymLower)]).join(" "))
    }
    return capitalize([verb, ...rest].join(" "))
  }
  return capitalize(words.join(" "))
}

const approval = (intent: CloudflareIntent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const d1NameFactIndex = intent.facts.findIndex((f) => f.key === cloudflareD1NameFactKey)
  const heroD1NameIndex = heroAction?.resource?.startsWith("d1/") === true && d1NameFactIndex >= 0 ? d1NameFactIndex : undefined
  const others = intent.actions.flatMap((action, i) => (i === hero ? [] : actionItems(i, action, `${action.action}: `)))
  return withinBounds([
    {
      title: heroAction === undefined ? "Cloudflare request" : approvalTitle(cloudflareOperationWords(intent.request.operationId), cloudflareActions[heroAction.action].description),
      items: [
        ...unshownItem(intent.facts),
        ...truncatedItem(intent.facts),
        ...(heroAction === undefined ? [] : actionItems(hero, heroAction, "", heroD1NameIndex)),
        code("/request/operationId", "Cloudflare operation"),
        code("/credential/id", "Cloudflare credential"),
      ],
    },
    { title: "Request details", items: factItems(intent, isPreview) },
    { title: "What scro found in the request", items: factItems(intent, isFinding) },
    { title: "Other actions in this request", items: others },
    {
      title: "Request",
      items: [
        code("/agentId", agentIdLabel(intent)),
        ...(intent.request.userAgent === undefined ? [] : [{ ref: "/request/userAgent", label: "User agent, which the agent sets", style: "agent" } satisfies ViewItem]),
        code("/request/method", "HTTP method"),
        code("/request/sentUrl", "URL as sent"),
        code("/request/url", "URL scro classified"),
        requestBodyItem(intent.request),
        { ref: "/request/bodyTruncated", label: "Body cut at 64 KiB", style: "plain" },
      ],
    },
  ])
}

/** Plain-language target label for an `anyResource` grant wildcard (`d1/*`, `kv/*`, `bucket/<jurisdiction>/*`). */
export const anyResourceLabel = (action: CloudflareActionName, resource: string | undefined): string => {
  if (action === "d1.query" || action === "d1.write") return "any D1 database in this account"
  if (action === "kv.write") return "any KV namespace in this account"
  if (action === "r2.object_write") {
    const match = /^bucket\/([^/]+)\/\*$/.exec(resource ?? "")
    const jurisdiction = match?.[1] ?? "default"
    return jurisdiction === "default" ? "any R2 bucket in this account" : `any R2 bucket in ${jurisdiction} in this account`
  }
  return resource ?? "any resource in this account"
}

/** A choice's label, from its scope only: what any request it covers does, in words. */
const widthLabel = (scope: CloudflareGrantScope): string => {
  const { action, width, targets } = scope
  const resource = targets.resource ?? ""
  const phrase = cloudflareReachPhrase(action, targets.resource ?? scope.resources?.[0])
  if (action === "r2.upload_part") return "Any part of this upload"
  if (width === "exact") return "This operation on these targets only"
  if (width === "anyResource") {
    // Wide d1.write excludes d1-create-database and d1-time-travel-restore.
    const widePhrase = action === "d1.write" ? "change, import into or undelete" : phrase
    return sentenceLabel(anySentence(action, widePhrase, anyResourceLabel(action, targets.resource)))
  }
  if (isCloudflareZoneWidth(width)) return sentenceLabel(anySentence(action, cloudflareZoneReachPhrase(action, targets.resource), zoneWidthTarget(scope)))
  if (width === teardownWidth) return "Create one D1 database, then delete only that database"
  if (width === "anyOperation" && !resource.startsWith("model/")) {
    const anyZone = action === "worker.route_write" && targets.zone === unknownText
    const shownZone = anyZone
      ? "on any zone"
      : targets.zone !== undefined && targets.zone !== unknownText && targets.zone !== "(none)"
        ? targets.zone
        : undefined
    const shownType = targets.recordType !== undefined && targets.recordType !== unknownText && targets.recordType !== "(none)" ? targets.recordType : undefined
    const named =
      scope.resources !== undefined
        ? severalWorkersTarget(scope.resources)
        : isCloudflareWorkerPrefix(targets.resource)
          ? `any Worker starting with ${targets.resource.slice("worker/".length, -1)}`
          : action === "access.app_write" && resource.startsWith("access/")
            ? `any Access app named ${resource.slice("access/".length)} on any domain`
            : namedTarget(cloudflareTargetNames, resource)
    const target = `${named}${shownZone === undefined ? "" : ` (${shownZone})`}${shownType === undefined ? "" : ` of type ${shownType}`}`
    return sentenceLabel(anySentence(action, phrase, target))
  }
  return sentenceLabel(modelSentence({ ...anyOperation(action, phrase), model: width === "anyModel" ? "any model" : resource.replace(/^model\//, "") }))
}

/** One grant choice at `width`. */
const grant = (intent: CloudflareIntent, width: string, scope: CloudflareGrantScope): GrantPresentation => {
  const targets = Object.keys(scope.targets).toSorted()
  return {
    label: label(widthLabel(scope)),
    tone: width === "exact" ? "info" : "warning",
    items: [
      code("/action", "Action"),
      code("/agentId", agentIdLabel(intent)),
      code("/width", "Width"),
      ...(scope.operationId === undefined ? [] : [code("/operationId", "Cloudflare operation")]),
      ...(scope.deletes === undefined ? [] : [code("/deletes", "Deletes what the create made, by")]),
      ...(targets.length === 0 ? [{ ref: "/targets", label: "Targets", style: "plain" } satisfies ViewItem] : targets.map((k) => code(`/targets/${k}`, scope.deletes !== undefined && k === "resource" ? "resource before the create" : k))),
      ...(scope.resources ?? []).map((_, i) => code(`/resources/${i}`, "Worker")),
      { ref: "/limit/minutes", label: "Minutes", style: "plain" },
      { ref: "/limit/uses", label: "Uses", style: "plain" },
    ],
  }
}

export const cloudflarePresenter: GatePresenter<CloudflareGateTypes> = {
  approval,
  grant,
  policyChange: cloudflarePolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it; `undefined` unless exactly one asks. */
export const cloudflareAskedAction = (intent: CloudflareIntent): CloudflareCallAction | undefined => {
  const asked = intent.actions.flatMap((a, i) => (a.mode === "ask" ? [i] : []))
  const [only] = asked
  return asked.length === 1 && only !== undefined ? cloudflareIntentAction(intent, only) : undefined
}

/** The D1 export and import, whose polls and steps repeat the start's operation with another body (§8.7). */
const d1Steps: ReadonlySet<string> = new Set(["d1-export-database", "d1-import-database"])

/** The actions whose approval preselects `anyOperation` on the one resource: a deploy's upload, settings and route steps, and a tail's open and close (§8.7, #5). */
const severalSteps: ReadonlySet<string> = new Set(["worker.deploy", "worker.settings_write", "worker.route_write", "worker.tail"])

/** The width a Cloudflare approval preselects for `action`, if any (§8.7, #5). */
export const cloudflarePreselectedWidth = (action: CloudflareCallAction): CloudflareGrantWidth | undefined => {
  const widths = cloudflareGrantWidthsFor(action)
  if (severalSteps.has(action.action) && widths.includes("anyOperation")) {
    if (action.action === "worker.route_write" && action.resource?.startsWith("worker/") !== true) return undefined
    return "anyOperation"
  }
  if ((action.action === "r2.upload_part" || d1Steps.has(action.operationId)) && widths.includes("exact")) return "exact"
  return undefined
}

/**
 * The grant offer of a Cloudflare approval for the one `ask` action: its
 * widths; `null` when the policy allows none. The approval page opens with
 * the deploy's, the tail's and the D1 export's width picked
 * (`cloudflarePreselectedWidth`), and the vault page shows what the person
 * picked there, so the offer itself names no choice (C287). `selected` are
 * the Workers picked there beside the request's own, which the `anyOperation`
 * choice then names.
 */
export const cloudflareGrantOffer = (policy: CloudflarePolicy, intent: CloudflareIntent, selected: ReadonlyArray<string> = []): GrantOffer | null => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return null
  if (cloudflareGrantCapFor(policy, action.action) === "none") return null
  const choices = cloudflareGrantWidthsFor(action).flatMap((width) => {
    const widthCap = cloudflareWidthCapFor(policy, action, width)
    if (widthCap === "none" || (width === teardownWidth && (intent.actions.length !== 1 || cloudflareTeardownMode(policy, intent.agentId, action) !== "ask"))) return []
    const scope = cloudflareGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 }, selected })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grant(intent, width, scope)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap: widthCap }]
  })
  return offerWithChoiceCaps({ action: action.action, choices, group: grantOfferGroup(intent.instanceId) })
}

export const cloudflareNoGrantReason = (policy: CloudflarePolicy, intent: CloudflareIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return undefined
  if (cloudflareGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return cloudflareGrantIssue(action)
}

const maxGroupedBindingsShown = 5
const maxUnknownTypeLabelLength = 40
const truncatedUploadMessage = "Part of this upload was too large for scro to read. The code may reach more than is listed."

/**
 * Binding types that stay out of the calm `info` Stores line and render at
 * `tone: "warning"` so they cannot be buried behind routine stores: Hyperdrive
 * database credentials/connections and AI / memory bindings.
 */
const elevatedBindingTypes: ReadonlySet<string> = new Set([
  "hyperdrive",
  "ai",
  "ai_search",
  "ai_search_namespace",
  "agent_memory",
])

/** Maps already-humanized binding labels (case-insensitive) to their canonical display form. */
const knownHumanBindingLabels: ReadonlyMap<string, string> = new Map(
  [
    ["kv", "KV"],
    ["durable object", "Durable Object"],
    ["r2", "R2"],
    ["d1", "D1"],
    ["queue", "Queue"],
    ["agent memory", "Agent Memory"],
    ["ai", "AI"],
    ["ai search", "AI Search"],
    ["ai search namespace", "AI Search namespace"],
    ["analytics", "Analytics"],
    ["analytics engine", "Analytics Engine"],
    ["artifacts", "Artifacts"],
    ["hyperdrive", "Hyperdrive"],
    ["images", "Images"],
    ["k2", "K2"],
    ["media", "Media"],
    ["pipelines", "Pipelines"],
    ["stream", "Stream"],
    ["vectorize", "Vectorize"],
    ["workflow", "Workflow"],
  ],
)

const isStoreBindingFact = (label: string): boolean =>
  label === "Finding: Store binding" || label === "Finding: Kept store binding"

const isSecretBindingFact = (label: string): boolean =>
  label === "Finding: Secret binding" || label === "Finding: Kept secret binding"

const isBindingsNotReadFact = (label: string): boolean =>
  label === "Finding: Bindings not read"

const isBodyNotReadFact = (label: string): boolean =>
  label.startsWith("Finding: Body not read")

/** Severity tier for a Cloudflare finding label; unknown labels fail closed to `danger`. */
const cloudflareFindingTone = (label: string): Tone => {
  if (isStoreBindingFact(label)) return "info"
  if (isSecretBindingFact(label) || isBindingsNotReadFact(label) || isBodyNotReadFact(label)) return "warning"
  return "danger"
}

/** Extracts the trailing quoted name (and optional legacy quoted type or humanized label) from a stored binding finding fact. */
const parseBindingFactFallback = (value: string): CloudflareBinding | undefined => {
  const match = /(?:^|\s)"((?:[^"\\]|\\.)*)"$/.exec(value)
  if (match?.[1] === undefined) return undefined
  const nameRaw = match[1]
  let name: string
  try {
    const parsed: unknown = JSON.parse(`"${nameRaw}"`)
    if (typeof parsed !== "string") return undefined
    name = parsed
  } catch {
    return undefined
  }
  const before = value.slice(0, match.index).trimEnd()
  const typeMatch = /"((?:[^"\\]|\\.)*)"$/.exec(before)
  if (typeMatch?.[1] !== undefined) {
    try {
      const parsedType: unknown = JSON.parse(`"${typeMatch[1]}"`)
      if (typeof parsedType === "string") return { type: parsedType, name }
    } catch {
      // Fall through to humanized phrase token lookup below.
    }
  }
  const tailType = /(?:the|Worker's)\s+(.+)$/.exec(before)?.[1]?.trim()
  return { type: tailType ?? "", name }
}

const displayTypeLabel = (type: string): string => {
  if (type === "") return "store"
  const human = knownHumanBindingLabels.get(type.toLowerCase())
  if (human !== undefined) return human
  const raw = cloudflareBindingTypeLabel(type)
  if (raw.startsWith('"') && raw.endsWith('"')) {
    return quoteSuppliedText(boundText(type, maxUnknownTypeLabelLength))
  }
  return boundText(raw, maxUnknownTypeLabelLength)
}

const isElevatedLabelOrType = (type: string): boolean => {
  if (elevatedBindingTypes.has(type)) return true
  const low = type.toLowerCase()
  return low === "hyperdrive" || low === "ai" || low === "ai search" || low === "ai search namespace" || low === "agent memory"
}

const formatBindingEntry = (binding: CloudflareBinding, includeType: boolean, maxNameLength?: number): string => {
  const rawName = binding.name === "" ? "(unnamed)" : maxNameLength === undefined ? binding.name : boundText(binding.name, maxNameLength)
  const quoted = binding.name === "" ? "(unnamed)" : quoteSuppliedText(rawName)
  if (!includeType) return quoted
  return `${quoted} (${displayTypeLabel(binding.type)})`
}

/**
 * Formats up to 5 bindings into one bounded summary line (`<= renderBounds.text`),
 * appending `, and N more` when more exist. Shrinks displayed names cleanly
 * and progressively reduces inline count below 5 if needed so `, and N more`
 * and every quote always stay intact within `renderBounds.text`.
 */
const formatGroupedBindings = (
  prefix: string,
  bindings: ReadonlyArray<CloudflareBinding>,
  includeType: boolean,
): string => {
  const maxShown = Math.min(bindings.length, maxGroupedBindingsShown)
  for (let count = maxShown; count >= 1; count--) {
    const shown = bindings.slice(0, count)
    const rest = bindings.length - count
    const suffix = rest > 0 ? `, and ${rest} more` : ""
    const full = `${prefix}${shown.map((b) => formatBindingEntry(b, includeType)).join(", ")}${suffix}`
    if (full.length <= renderBounds.text) return full
    const longestName = shown.reduce((max, b) => Math.max(max, b.name.length), 1)
    let lo = 1
    let hi = longestName
    let best: string | undefined
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2)
      const candidate = `${prefix}${shown.map((b) => formatBindingEntry(b, includeType, mid)).join(", ")}${suffix}`
      if (candidate.length <= renderBounds.text) {
        best = candidate
        lo = mid + 1
      } else {
        hi = mid - 1
      }
    }
    if (best !== undefined) return best
  }
  const restSuffix = bindings.length > 0 ? `, and ${bindings.length} more` : ""
  return boundText(`${prefix.trimEnd().replace(/:$/, "")}${restSuffix}`, renderBounds.text)
}

const structuredBindingsOf = (intent: CloudflareIntent, types: ReadonlySet<string>): ReadonlyArray<CloudflareBinding> => [
  ...intent.actions.flatMap((a) => (a.worker?.bindings ?? []).filter((b) => types.has(b.type))),
  ...intent.actions.flatMap((a) => (a.kept ?? []).filter((b) => types.has(b.type))),
]

const renderGroupedLine = (
  label: string,
  bindings: ReadonlyArray<CloudflareBinding>,
  includeType: boolean,
  tone: Tone,
  verb: (count: number) => string,
): ReadonlyArray<ContextLine> =>
  bindings.length === 0 ? [] : [contextLine(label, formatGroupedBindings(verb(bindings.length), bindings, includeType), tone)]

const buildGroupedStoreLines = (
  intent: CloudflareIntent,
  facts: ReadonlyArray<{ readonly label: string; readonly value: string }>,
): ReadonlyArray<ContextLine> => {
  const structuredStores = structuredBindingsOf(intent, cloudflareStoreBindingTypes)
  const structuredAi = structuredBindingsOf(intent, new Set(["ai"]))
  let routine: Array<CloudflareBinding> = []
  let elevated: Array<CloudflareBinding> = []
  const fallback: Array<ContextLine> = []

  if (facts.length > 0 && structuredStores.length === facts.length) {
    routine = structuredStores.filter((b) => !elevatedBindingTypes.has(b.type))
    elevated = [...structuredStores.filter((b) => elevatedBindingTypes.has(b.type)), ...structuredAi]
  } else {
    for (const fact of facts) {
      const entry = parseBindingFactFallback(fact.value)
      if (entry === undefined) fallback.push(contextLine(fact.label, fact.value, "info"))
      else if (isElevatedLabelOrType(entry.type)) elevated.push(entry)
      else routine.push(entry)
    }
    elevated.push(...structuredAi)
  }

  return [
    ...renderGroupedLine(
      "Hyperdrive & AI",
      elevated,
      true,
      "warning",
      (n) => `The code can use ${n} elevated ${n === 1 ? "binding" : "bindings"}: `,
    ),
    ...renderGroupedLine(
      "Stores",
      routine,
      true,
      "info",
      (n) => `The code can reach ${n} ${n === 1 ? "store" : "stores"}: `,
    ),
    ...fallback,
  ]
}

const buildGroupedSecretLines = (
  intent: CloudflareIntent,
  facts: ReadonlyArray<{ readonly label: string; readonly value: string }>,
): ReadonlyArray<ContextLine> => {
  if (facts.length === 0) return []
  const structured = structuredBindingsOf(intent, cloudflareSecretBindingTypes)
  if (structured.length === facts.length) {
    return renderGroupedLine(
      "Secrets",
      structured,
      false,
      "warning",
      (n) => `The code can read ${n} ${n === 1 ? "secret" : "secrets"}: `,
    )
  }
  const parsed: Array<CloudflareBinding> = []
  const fallback: Array<ContextLine> = []
  for (const fact of facts) {
    const entry = parseBindingFactFallback(fact.value)
    if (entry === undefined) fallback.push(contextLine(fact.label, fact.value, "warning"))
    else parsed.push(entry)
  }
  return [
    ...renderGroupedLine(
      "Secrets",
      parsed,
      false,
      "warning",
      (n) => `The code can read ${n} ${n === 1 ? "secret" : "secrets"}: `,
    ),
    ...fallback,
  ]
}

/** The Cloudflare lines of an approval's unsigned context, before the generic ones. */
export const cloudflareApprovalContext = (policy: CloudflarePolicy, intent: CloudflareIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const findingFacts = intent.facts.filter((f) => f.key.startsWith("finding:"))
  const wholeBodyUnshown = intent.facts.some((f) => f.key === unshownKey && f.value === wholeBody)
  const hasBindingsNotRead = findingFacts.some((f) => isBindingsNotReadFact(f.label))
  const truncationCausedBindings =
    intent.request.bodyTruncated &&
    intent.actions.some((a) => a.worker?.metadata === "partial" || a.worker?.metadata === "unread")
  // Merge unseen-body + incomplete-metadata ONLY when both fire for the >64 KiB truncation cause.
  const mergeTruncatedUpload = hasBindingsNotRead && truncationCausedBindings && wholeBodyUnshown

  const unshownLines = mergeTruncatedUpload
    ? [contextLine("Upload cut", truncatedUploadMessage, "warning")]
    : unshownContext(intent.facts)

  const storeFacts = findingFacts.filter((f) => isStoreBindingFact(f.label))
  const secretFacts = findingFacts.filter((f) => isSecretBindingFact(f.label))
  const otherFindings = findingFacts
    .filter(
      (f) =>
        !isStoreBindingFact(f.label) &&
        !isSecretBindingFact(f.label) &&
        !(mergeTruncatedUpload && isBindingsNotReadFact(f.label)),
    )
    .map((f) => contextLine(f.label, f.value, cloudflareFindingTone(f.label)))

  const dangerFindings = otherFindings.filter((l) => l.tone === "danger")
  const warningFindings = otherFindings.filter((l) => l.tone === "warning")
  const storeLines = buildGroupedStoreLines(intent, storeFacts)
  const elevatedLines = storeLines.filter((l) => l.tone === "warning")
  const routineStoreLines = storeLines.filter((l) => l.tone !== "warning")
  const secretLines = buildGroupedSecretLines(intent, secretFacts)
  const reason = offer === null ? cloudflareNoGrantReason(policy, intent) : undefined
  return [
    ...unshownLines,
    ...truncatedContext(intent.facts),
    ...dangerFindings,
    ...secretLines,
    ...elevatedLines,
    ...warningFindings,
    ...routineStoreLines,
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}
