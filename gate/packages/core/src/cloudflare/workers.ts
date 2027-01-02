/**
 * The Workers of a Cloudflare account as an observed dimension
 * (C-observed-values): which signed records name one, which actions let one
 * grant cover several, and the policy rules several expand into.
 *
 * A value is the resource a request targets, `worker/<name>`. The pattern
 * takes a script name in the letters Cloudflare gives it and nothing else, so
 * a Worker of a dispatch namespace (`worker/<namespace>/<name>`), a glob and a
 * look-alike in another script never match.
 *
 * A bundle member may name the Workers of one name prefix instead, as
 * `worker/<prefix>*` (C-cloudflare-worker-prefix-grants).
 */
import type { ObservableDimension, ObservedValue } from "../observed"
import { globMatches, sampleGlobCells } from "../pattern"
import type { CloudflareActionName } from "./actions"
import type { CloudflareGrantScope } from "./grant"
import type { CloudflareIntent } from "./intent"
import type { CloudflarePolicy, CloudflareRule } from "./policy"

export const cloudflareWorkerPattern = "^worker/[a-z0-9_][a-z0-9_-]{0,127}$"
const workerPattern = new RegExp(cloudflareWorkerPattern)

export const isCloudflareWorker = (resource: string | undefined): resource is string => resource !== undefined && workerPattern.test(resource)

/** `worker/<prefix>*`, with at least one letter of the name before the `*`. */
const workerPrefixPattern = /^worker\/[a-z0-9_][a-z0-9_-]{0,126}\*$/

export const isCloudflareWorkerPrefix = (resource: string | undefined): resource is string => resource !== undefined && workerPrefixPattern.test(resource)

/** Whether a grant would read `resource` as a pattern: a trailing `*`, or any `*` in a Worker's name. */
export const readsAsCloudflarePattern = (resource: string): boolean => resource.endsWith("*") || (resource.startsWith("worker/") && resource.includes("*"))

/**
 * Whether the Worker prefix `prefix` covers `resource`: a Worker whose name
 * starts with it, or a prefix at least as long. Never another kind, nor a
 * dispatch namespace's Worker.
 */
export const cloudflareWorkerPrefixCovers = (prefix: string, resource: string): boolean =>
  isCloudflareWorkerPrefix(prefix) && (isCloudflareWorker(resource) || isCloudflareWorkerPrefix(resource)) && globMatches(prefix, resource)

const workerNameChars = [..."_-0123456789abcdefghijklmnopqrstuvwxyz"]

/** A rule resource narrowed to what can match a valid non-namespace Worker under `prefix`. */
const narrowWorkerPattern = (prefix: string, resource: string | undefined): string | undefined => {
  if (resource === undefined || !globMatches(prefix, resource)) return undefined
  if (!resource.endsWith("*")) return workerPattern.test(resource) ? resource : undefined
  if (workerPrefixPattern.test(resource)) return resource
  const stem = resource.slice(0, -1)
  // A 128-character prefix matches only that one valid Worker; appending a character would exceed 128 and be dropped.
  return workerPattern.test(stem) ? stem : undefined
}

/**
 * Workers that stand for every one `prefix` covers: `policy` decides each
 * other Worker of the prefix as it decides one of these. `undefined` when no
 * sample can be told apart from the policy's rules.
 */
export const cloudflareWorkerPrefixSamples = (policy: Pick<CloudflarePolicy, "rules">, prefix: string): ReadonlyArray<string> | undefined => {
  if (!isCloudflareWorkerPrefix(prefix)) return undefined
  const narrower = policy.rules.flatMap((rule) => {
    const matched = narrowWorkerPattern(prefix, rule.resource)
    return matched === undefined ? [] : [matched]
  })
  const samples = sampleGlobCells([prefix, ...narrower], { chars: workerNameChars })
    ?.map((cell) => cell.value)
    .filter((value) => isCloudflareWorker(value) && cloudflareWorkerPrefixCovers(prefix, value))
  return samples === undefined || samples.length === 0 ? undefined : samples
}

const accountPattern = /^[0-9a-f]{32}$/

/**
 * The steps of a deploy and a tail: the actions the policy page's card writes
 * one rule per Worker for, and whose bundle member may name `worker/<prefix>*`.
 */
export const cloudflareWorkerRuleActions = [
  "assets.upload",
  "secret.write",
  "worker.deploy",
  "worker.route_write",
  "worker.settings_write",
  "worker.tail",
] as const satisfies ReadonlyArray<CloudflareActionName>

/** The actions whose grant may name several Workers, each by its name: those and a delete. */
export const cloudflareSeveralWorkersActions = [...cloudflareWorkerRuleActions, "worker.delete"] as const satisfies ReadonlyArray<CloudflareActionName>

const severalWorkers: ReadonlySet<string> = new Set(cloudflareSeveralWorkersActions)
const prefixedWorkers: ReadonlySet<string> = new Set(cloudflareWorkerRuleActions)

export const takesSeveralWorkers = (action: CloudflareActionName): boolean => severalWorkers.has(action)

/** Whether a bundle member of `action` may name `worker/<prefix>*`: a delete names each Worker it may remove. */
export const takesWorkerPrefix = (action: CloudflareActionName): boolean => prefixedWorkers.has(action)

const workersIn = (partition: string | undefined, resources: ReadonlyArray<string | undefined>): ReadonlyArray<ObservedValue> =>
  partition === undefined || !accountPattern.test(partition) ? [] : resources.filter(isCloudflareWorker).map((value) => ({ partition, value }))

const askedWorkers = (intent: CloudflareIntent): ReadonlyArray<ObservedValue> =>
  intent.actions.flatMap((a) => (a.mode !== "ask" || a.unknown.includes("account") || a.unknown.includes("resource") ? [] : workersIn(a.account, [a.resource])))

const deletesWorker = (intent: CloudflareIntent): boolean => intent.actions.some((a) => a.mode === "ask" && a.action === "worker.delete")

export const cloudflareWorkerDimension: ObservableDimension<CloudflareIntent, CloudflareGrantScope, CloudflarePolicy> = {
  dimension: "worker",
  partitionKey: "account",
  valuePattern: cloudflareWorkerPattern,
  // A yes to a delete leaves no Worker to offer.
  ofIntent: (intent) => (deletesWorker(intent) ? [] : askedWorkers(intent)),
  // A Worker that waits to be deleted is offered beside another delete only, and one that waits for anything else never beside a delete.
  ofWaiting: (waiting, asked) => (deletesWorker(waiting) === deletesWorker(asked) ? askedWorkers(waiting) : []),
  ofScope: (scope) => (scope.action === "worker.delete" ? [] : workersIn(scope.targets.account, scope.resources ?? [scope.targets.resource])),
  ofPolicy: (policy) => policy.rules.flatMap((rule) => (rule.mode === "deny" || rule.action === "worker.delete" ? [] : workersIn(rule.account, [rule.resource]))),
}

const sameScope = (a: CloudflareRule, b: CloudflareRule): boolean =>
  a.action === b.action && a.account === b.account && a.resource === b.resource && a.zone === b.zone && a.when === undefined && b.when === undefined

/** `policy` with one rule per Worker for `action`: a rule with the same scope takes the mode in place. */
export const withCloudflareWorkerRules = (
  policy: CloudflarePolicy,
  input: { readonly action: CloudflareActionName; readonly account: string; readonly workers: ReadonlyArray<string>; readonly mode: CloudflareRule["mode"] },
): CloudflarePolicy => ({
  ...policy,
  rules: input.workers.reduce<ReadonlyArray<CloudflareRule>>((rules, resource) => {
    const rule: CloudflareRule = { action: input.action, account: input.account, resource, mode: input.mode }
    return rules.some((r) => sameScope(r, rule)) ? rules.map((r) => (sameScope(r, rule) ? { ...r, mode: input.mode } : r)) : [...rules, rule]
  }, policy.rules),
})
