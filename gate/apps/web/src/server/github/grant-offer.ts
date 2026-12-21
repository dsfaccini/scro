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
  githubPolicyRules,
  grantCapFor,
  grantExclusions,
  grantLoophole,
  grantScopeFor,
  grantScopeOf,
  type Intent,
  type IntentAction,
  noGrantReason,
  offeredGrantWidths,
  type Policy,
} from "@scro/core/github"
import { type ContextLine, contextLine, grantLoopholeContext, grantOfferGroup, groupOf, unshownContext } from "@scro/core"
import { Result } from "effect"
import { grantChoiceKey } from "../../lib/grant-words"
import { checkedGrantWith, grantOfferWith } from "../vault/grant-offer"
import { githubPresenter } from "./present"

/** The one `ask` action of an intent, when there is exactly one: a grant covers one action. */
export const askedAction = (intent: Intent) => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  return asked.length === 1 ? asked[0] : undefined
}

/** One grant the vault page offers: a width, and the optional exclusions the person let through. */
export interface GrantChoiceOf {
  readonly key: string
  readonly width: GrantWidth
  readonly letThrough: ReadonlyArray<ExclusionKey>
}

/**
 * The grants the page offers for `action`, narrowest first: each width
 * `offeredGrantWidths` names with every exclusion, then, right after it, the
 * same with the optional ones let through (approval-options §6.3), as
 * `grantChoiceKey` names them.
 */
export const grantChoices = (policy: Policy, action: IntentAction): ReadonlyArray<GrantChoiceOf> => {
  const { optional } = grantExclusions(action)
  return offeredGrantWidths(policy, action).flatMap((width) => [
    { key: grantChoiceKey(width, []), width, letThrough: [] },
    ...(optional.length === 0 ? [] : [{ key: grantChoiceKey(width, optional), width, letThrough: optional }]),
  ])
}

/** The offer for `intent` under `policy`, or `null` when the policy allows no grant for it. */
export const grantOffer = (policy: Policy, intent: Intent): GrantOffer | null => {
  const action = askedAction(intent)
  if (action === undefined) return null
  const choices = grantChoices(policy, action)
  const caps = choices.map((c) => grantCapFor(policy, action.action, c.width))
  const timed = caps.filter((c) => c !== "none")
  if (timed.length === 0) return null
  const cap = timed.reduce((acc, c) => ({
    minutes: Math.max(acc.minutes, c.minutes),
    uses: Math.max(acc.uses, c.uses),
  }))
  return grantOfferWith({
    action: action.action,
    cap,
    widths: choices.map((c) => c.key),
    group: grantOfferGroup("instanceId" in intent ? intent.instanceId : undefined),
    scopeAt: (key, limit) => {
      const choice = choices.find((c) => c.key === key)
      return choice === undefined
        ? undefined
        : grantScopeOf({ agentId: intent.agentId, action, limit, width: choice.width, letThrough: choice.letThrough })
    },
    present: (key, scope) => githubPresenter.grant(intent, key, scope),
  })
}

/**
 * The grant the person signed, checked against the policy in force now: a
 * signed text that decodes as a grant scope and equals what `grantScopeFor`
 * builds for its limit at one of the widths.
 */
export const checkedGrant = (policy: Policy, intent: Intent, text: string): Result.Result<GrantScope, string> => {
  const action = askedAction(intent)
  if (action === undefined) return Result.fail("This approval cannot create a grant.")
  const { optional } = grantExclusions(action)
  const expectedGroup = groupOf("instanceId" in intent ? intent.instanceId : undefined)
  return checkedGrantWith({
    text,
    scope: GrantScopeSchema,
    widthsOf: (scope): ReadonlyArray<GrantChoiceOf & { readonly groupId?: string }> => {
      if (scope.groupId !== undefined && scope.groupId !== expectedGroup) return []
      const widths: ReadonlyArray<GrantWidth> = scope.wholeRepo
        ? ["wholeRepo"]
        : scope.anyCommit === true
          ? ["anyCommit"]
          : scope.anyWorkflow === true
            ? ["anyWorkflow"]
            : scope.anyRef === true
              ? ["anyRef"]
              : ["exact", "anyPr"]
      return widths.flatMap((width) =>
        [[], optional].map((letThrough) => ({
          key: grantChoiceKey(width, letThrough),
          width,
          letThrough,
          ...(scope.groupId === undefined ? {} : { groupId: scope.groupId }),
        })),
      )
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

/** Why the intent's one `ask` action gets no grant, when the action rules it out. */
export const noGrant = (policy: Policy, intent: Intent): string | null => {
  const action = askedAction(intent)
  return action === undefined ? null : (noGrantReason(policy, action) ?? null)
}

/**
 * The loophole warning of the grant the person chose on the approval page
 * (`grantLoophole`); none for approve once, as the vault page then offers
 * no grant (C287).
 */
const chosenLoophole = (policy: Policy, intent: Intent, action: IntentAction, offer: GrantOffer) => {
  const chosen = offer.chosen
  const choice = chosen === null ? undefined : grantChoices(policy, action).find((c) => c.key === chosen.width)
  if (choice === undefined) return undefined
  const scope = grantScopeOf({ agentId: intent.agentId, action, limit: offer.cap, width: choice.width, letThrough: choice.letThrough })
  return scope === undefined ? githubPolicyRules.meta(action.action).loophole : grantLoophole(scope)
}

/**
 * The GitHub lines of an approval's unsigned context: what the request
 * sends that the approval does not show, then why no grant is offered, or
 * the loophole warning of the grant it would allow.
 */
export const approvalContext = (policy: Policy, intent: Intent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const unshown = unshownContext(intent.facts)
  const action = askedAction(intent)
  if (action === undefined) return unshown
  if (offer === null) {
    const reason = noGrantReason(policy, action)
    return [...unshown, ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")])]
  }
  return [...unshown, ...grantLoopholeContext(action.action, chosenLoophole(policy, intent, action, offer))]
}
