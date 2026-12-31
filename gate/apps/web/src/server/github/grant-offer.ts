/**
 * The GitHub gate's grant offer and its check at `approval.finish`, over the
 * generic `grantOfferWith` and `checkedGrantWith` (`../vault/grant-offer.ts`).
 */
import {
  type ExclusionKey,
  type GrantOffer,
  type GrantScope,
  GrantScope as GrantScopeSchema,
  type GrantWidth,
  grantCapFor,
  grantExclusions,
  grantScopeFor,
  grantScopeOf,
  type Intent,
  noGrantReason,
  offeredGrantWidths,
  type Policy,
} from "@scro/core/github"
import { type ContextLine, contextLine, grantOfferGroup, groupOf, unshownContext } from "@scro/core"
import { Result } from "effect"
import { checkedGrantWith, grantOfferWith } from "../vault/grant-offer"
import { githubPresenter } from "./present"

/** The one `ask` action of an intent, when there is exactly one: a grant covers one action. */
export const askedAction = (intent: Intent) => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  return asked.length === 1 ? asked[0] : undefined
}

/** One grant a signed text may name: a width, and the optional exclusions it leaves out. */
interface SignedChoice {
  readonly width: GrantWidth
  readonly letThrough: ReadonlyArray<ExclusionKey>
}

/**
 * The offer for `intent` under `policy`, narrowest first, each width with
 * every exclusion (C-sentence-approval-form), or `null` when the policy allows no
 * grant for it.
 */
export const grantOffer = (policy: Policy, intent: Intent): GrantOffer | null => {
  const action = askedAction(intent)
  if (action === undefined) return null
  const widths = offeredGrantWidths(policy, action)
  const caps = widths.map((width) => grantCapFor(policy, action.action, width))
  const timed = caps.filter((c) => c !== "none")
  if (timed.length === 0) return null
  const cap = timed.reduce((acc, c) => ({
    minutes: Math.max(acc.minutes, c.minutes),
    uses: Math.max(acc.uses, c.uses),
  }))
  return grantOfferWith({
    action: action.action,
    cap,
    widths,
    capAt: (width) => grantCapFor(policy, action.action, width),
    group: grantOfferGroup("instanceId" in intent ? intent.instanceId : undefined),
    scopeAt: (width, limit) => grantScopeOf({ agentId: intent.agentId, action, limit, width }),
    present: (width, scope) => githubPresenter.grant(intent, width, scope),
  })
}

/**
 * The grant the person signed, checked against the policy in force now: a
 * signed text that decodes as a grant scope and equals what `grantScopeFor`
 * builds for its limit at one of the widths. A text that leaves out an
 * optional exclusion still passes: a vault page opened on an older offer may
 * have shown and signed it.
 */
export const checkedGrant = (policy: Policy, intent: Intent, text: string): Result.Result<GrantScope, string> => {
  const action = askedAction(intent)
  if (action === undefined || action.action === "repo.create") {
    return Result.fail("This approval cannot create a grant.")
  }
  const { optional } = grantExclusions(action)
  const expectedGroup = groupOf("instanceId" in intent ? intent.instanceId : undefined)
  return checkedGrantWith({
    text,
    scope: GrantScopeSchema,
    widthsOf: (scope): ReadonlyArray<SignedChoice & { readonly groupId?: string }> => {
      if (scope.groupId !== undefined && scope.groupId !== expectedGroup) return []
      const widths: ReadonlyArray<GrantWidth> = scope.wholeRepo
        ? ["wholeRepo"]
        : scope.anyCommit === true
          ? ["anyCommit"]
          : scope.anyWorkflow === true
            ? ["anyWorkflow"]
            : scope.anyRef === true
              ? ["anyRef"]
              : (action.targets.pr !== undefined && scope.targets.pr === undefined) ||
                  (action.targets.headSha !== undefined && scope.targets.headSha === undefined)
                ? ["anyPr", "exact"]
                : ["exact", "anyPr"]
      const letThrough = optional.filter((key) => scope.targets[key] !== false)
      return widths.map((width) => ({
        width,
        letThrough,
        ...(scope.groupId === undefined ? {} : { groupId: scope.groupId }),
      }))
    },
    expected: (choice, limit) =>
      Result.mapError(
        grantScopeFor(policy, {
          agentId: intent.agentId,
          ...(choice.groupId === undefined ? {} : { groupId: choice.groupId }),
          action,
          limit,
          width: choice.width,
          letThrough: choice.letThrough,
        }),
        (error) => error.message,
      ),
  })
}

/** Why the intent's `ask` actions get no grant, when the actions or policy caps rule it out. */
export const noGrant = (policy: Policy, intent: Intent): string | null => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = askedAction(intent)
  return action === undefined ? null : (noGrantReason(policy, action) ?? null)
}

/**
 * The GitHub lines of an approval's unsigned context: what the request
 * sends that the approval does not show, then why no grant is offered.
 */
export const approvalContext = (policy: Policy, intent: Intent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const unshown = unshownContext(intent.facts)
  if (offer !== null) return unshown
  const reason = noGrant(policy, intent)
  return [...unshown, ...(reason === null ? [] : [contextLine("No grant", reason, "info")])]
}
