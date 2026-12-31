/**
 * The store choice "Let agents do what this token allows" for a Cloudflare
 * key (C365, `docs/design/service-onboarding.md` P9): the policy version it
 * signs adds one `allow` rule per action, scoped to the token's account, to
 * the policy in force.
 *
 * - **One rule per action, never `*`.** The policy keeps each action's
 *   default rule, which names no account. A `*` rule on the account is
 *   narrower in scope but wider in action, so it ties with every default and
 *   the stricter mode wins: each ask stays. A rule that names the action and
 *   the account is narrower than its default in scope alone, so it wins.
 * - **What stays.** Locked actions stay denied, as in every policy, and so
 *   do the actions whose default is `deny`. An action whose account the gate
 *   cannot tell, such as a GraphQL analytics query without a single readable target, matches an `allow` rule
 *   only through `*` (doubt, §8.4), so it keeps its default; so does a call
 *   on another account or on a user route, which names none.
 * - **Rules, not credentials.** A Cloudflare rule names no credential, so
 *   the rules cover every Cloudflare key on that account.
 */
import { Effect, Result } from "effect"
import { decodeUtf8, isJsonObject, parseStrictJsonText } from "../github/classify/json"
import { type CloudflareActionName, cloudflareActionNames, cloudflareActions } from "./actions"
import { CloudflareLookupFailed, CloudflareResolver } from "./lookup"
import { cloudflareOtherAction, type CloudflarePolicy, type CloudflareRule } from "./policy"
import { cloudflareAllCellsAllowOnAccount, maxCloudflareDiffWork } from "./policy-diff"
import { cloudflareHost } from "./read"

/** The actions the choice allows: every one neither locked nor `deny` by default. */
export const cloudflareStoreChoiceActions: ReadonlyArray<CloudflareActionName> = cloudflareActionNames.filter(
  (name) => !cloudflareActions[name].locked && cloudflareActions[name].defaultMode !== "deny",
)

/** The actions that stay denied under the choice: the locked ones and the `deny` rows. */
export const cloudflareStoreChoiceDenied: ReadonlyArray<CloudflareActionName> = cloudflareActionNames.filter(
  (name) => !cloudflareStoreChoiceActions.includes(name),
)

/** A Cloudflare account id: 32 lowercase hex. */
export const cloudflareAccountId = /^[0-9a-f]{32}$/

/** The choice's rules for one account. */
export const cloudflareStoreChoiceRules = (account: string): ReadonlyArray<CloudflareRule> =>
  cloudflareStoreChoiceActions.map((action) => ({ action, account, mode: "allow" }))

const isChoiceRule = (rule: CloudflareRule, account: string) =>
  rule.mode === "allow" && rule.account === account && rule.zone === undefined && rule.resource === undefined && rule.when === undefined

/** `policy` with the choice's rules for `account` that it lacks, after its own. */
export const withCloudflareStoreChoice = (policy: CloudflarePolicy, account: string): CloudflarePolicy => {
  const held = new Set(policy.rules.filter((r) => isChoiceRule(r, account)).map((r) => r.action))
  return { ...policy, rules: [...policy.rules, ...cloudflareStoreChoiceRules(account).filter((r) => !held.has(r.action))] }
}

const otherName: CloudflareActionName = "write.other"

/**
 * Whether `policy` already allows every store-choice action on `account`
 * across all machines, zones, resources, and conditions. Directly evaluates
 * `policy` over every sampled cell on `account`, failing closed to `false` on
 * invalid `account`, stricter same-scope or narrower `ask`/`deny` rules,
 * unsampleable globs, or work-budget exhaustion.
 */
export const cloudflareStoreChoiceAllowed = (
  policy: CloudflarePolicy,
  account: string,
  work: number = maxCloudflareDiffWork,
): boolean => {
  if (!cloudflareAccountId.test(account)) return false
  const operations = [
    ...new Set(
      policy.rules.flatMap((r) => (r.action.startsWith(`${cloudflareOtherAction}:`) ? [r.action.slice(cloudflareOtherAction.length + 1)] : [])),
    ),
  ].sort()
  const subjects: ReadonlyArray<{ readonly action: CloudflareActionName; readonly operation?: string }> = [
    ...cloudflareStoreChoiceActions.map((action) => (action === otherName ? { action, operation: "" } : { action })),
    ...operations.map((operation) => ({ action: otherName, operation })),
  ]
  return cloudflareAllCellsAllowOnAccount(policy, account, subjects, work)
}

/** One account a token reaches, as `GET /accounts` names it. */
export interface CloudflareAccount {
  readonly id: string
  /** Cloudflare's name for it: shown beside the id, never matched. */
  readonly name: string
}

/** The path the gate reads a token's accounts at, one of `cloudflareFetchPaths`. */
export const cloudflareAccountsPath = "/client/v4/accounts"

/**
 * The accounts the token reaches: `GET /accounts` with the credential, through
 * the read-through fetch. It sends no query, so it reads Cloudflare's first
 * page, 20 accounts. Fails on any answer but a `200` v4 envelope whose every
 * account has a 32-hex id and a name.
 */
export const readCloudflareAccounts = (credentialId: string) =>
  Effect.gen(function* () {
    const answer = yield* (yield* CloudflareResolver).fetch(credentialId, `https://${cloudflareHost}${cloudflareAccountsPath}`)
    const text = decodeUtf8(answer.body)
    const parsed = text === undefined ? undefined : parseStrictJsonText(text)
    const body = parsed !== undefined && Result.isSuccess(parsed) ? parsed.success : undefined
    const result = isJsonObject(body) && body.success === true ? body.result : undefined
    if (answer.status !== 200 || !Array.isArray(result)) {
      return yield* new CloudflareLookupFailed({ detail: `Cloudflare answered ${cloudflareAccountsPath} with ${answer.status}` })
    }
    const accounts: Array<CloudflareAccount> = []
    for (const a of result) {
      if (!isJsonObject(a) || typeof a.id !== "string" || !cloudflareAccountId.test(a.id) || typeof a.name !== "string") {
        return yield* new CloudflareLookupFailed({ detail: `Cloudflare's ${cloudflareAccountsPath} answer does not read` })
      }
      accounts.push({ id: a.id, name: a.name })
    }
    return accounts
  })
