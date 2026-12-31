/**
 * The Polar gate's signed intent: what the approval shows, from the body and
 * the lookups the classifier made for this very request.
 *
 * Text a customer, the organization or the agent wrote sits in facts whose key
 * starts with `polar:text:`, which the presenter marks as text scro did not
 * check. A fact under `polar:detail:` shows in the folded section.
 */
import { Effect, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { GatheredIntent } from "../gate-module"
import { type IntentFact, intentActionSchema, intentSchemas, intentVersion, parseIntentWith } from "../intent-schema"
import { recheckDifferenceWith, type RecheckRules, standingDenyKeyWith } from "../recheck"
import { unshownFact } from "../unshown"
import { type PolarActionName, polarActions } from "./actions"
import { type PolarCallAction, polarTargetKinds, type PolarTargetKind, type PolarTargets } from "./classify"
import { PolarActionNameSchema, polarActionReach, PolarCredential, type PolarDecision } from "./policy"

const optional = Schema.optionalKey

export const PolarTargetsSchema = Schema.Struct({
  credential: Schema.String,
  route: Schema.String,
  item: optional(Schema.String),
  customer: optional(Schema.String),
  product: optional(Schema.String),
  benefit: optional(Schema.String),
  order: optional(Schema.String),
  currency: optional(Schema.String),
  amount: optional(Schema.Int),
  change: optional(Schema.String),
  resumes: optional(Schema.Literal(true)),
  revokeBenefits: optional(Schema.Boolean),
  paymentMethodId: optional(Schema.String),
  status: optional(Schema.String),
  refunded: optional(Schema.Int),
})

export const PolarIntentAction = intentActionSchema(PolarActionNameSchema, PolarTargetsSchema)
export type PolarIntentAction = typeof PolarIntentAction.Type

const schemas = intentSchemas(PolarIntentAction, PolarCredential)
export const PolarIntent = schemas.Intent
export type PolarIntent = typeof PolarIntent.Type
export type PolarIntentV3 = typeof schemas.IntentV3.Type
export const parsePolarIntent = parseIntentWith(PolarIntent)

// ---------------------------------------------------------------- words

/** The action and its target in one line, by ids alone: the agent reads it, so it names no customer. */
export const describePolar = (action: { readonly action: PolarActionName; readonly targets: PolarTargets; readonly view?: PolarCallAction["view"] }): string => {
  if (action.view !== undefined) return action.view.summary
  const on = action.targets.order ?? action.targets.item ?? action.targets.customer
  return `${polarActionReach[action.action]}${on === undefined ? "" : ` (${on})`}`
}

// ---------------------------------------------------------------- re-check

type Comparable = { readonly action: PolarActionName; readonly operation?: string; readonly targets: PolarTargets; readonly view?: PolarCallAction["view"] }

const nouns: Partial<Record<PolarTargetKind, string>> = { refunded: "refunded amount", amount: "amount", change: "change", item: "item", revokeBenefits: "revoke benefits", paymentMethodId: "payment method" }

const recheckRules: RecheckRules<PolarTargetKind, Comparable> = {
  // An order's refunded amount and an item's status are among them: when either moved since the page was built, the gate asks again.
  recheckedTargets: polarTargetKinds,
  targetNouns: nouns,
  describe: describePolar,
  cannotRecheck: (described) => `scro: denied ${described}: scro could not read it again`,
  standingDenyForm: ({ targets: { status: _status, refunded: _refunded, ...targets }, ...action }) => ({ ...action, targets }),
}

export const polarRecheckDifference = (signed: ReadonlyArray<PolarIntentAction | PolarCallAction>, fresh: ReadonlyArray<PolarCallAction>): string | undefined => recheckDifferenceWith(recheckRules, signed, fresh)

export const polarStandingDenyKey = (agentId: string, actions: ReadonlyArray<PolarCallAction>): string => standingDenyKeyWith(recheckRules, agentId, actions)

// ---------------------------------------------------------------- facts

const fact = (key: string, label: string, value: string): IntentFact => ({ key: `polar:${key}`, label, value, code: false })

/** What the approval shows. The lookups ran as the request was classified, so nothing is read again here. */
export const gatherPolarIntent = (_call: AuthorizeRequest, decision: PolarDecision): Effect.Effect<GatheredIntent> => {
  const asked = decision.actions.flatMap(({ action, mode }) => (mode === "ask" ? [action] : []))
  const [first] = asked
  if (first === undefined) return Effect.succeed({ facts: [], agentText: [], unreviewable: [] })
  const heading = first.view?.title ?? polarActions[first.action].description
  // Several actions of one request act on one subscription, so a fact they share shows once.
  const facts = new Map<string, IntentFact>()
  for (const [i, action] of asked.entries()) {
    for (const f of action.view?.facts ?? []) {
      const had = facts.get(f.key)
      if (had === undefined) facts.set(f.key, f)
      else if (had.value !== f.value) facts.set(`${f.key}:${i}`, { ...f, key: `${f.key}:${i}` })
    }
  }
  // The allowed actions' members go out with the approval too.
  const unshown = [...new Set(decision.actions.flatMap(({ action }) => action.view?.unshown ?? []))].sort()
  return Effect.succeed({
    facts: [
      fact("title", "Request", asked.length === 1 ? heading : `${[...heading].slice(0, 66).join("")} and ${asked.length - 1} more`),
      fact("summary", "Summary", asked.map(describePolar).join(" and ")),
      ...(asked.length === 1 ? [] : asked.map((action, i) => fact(`does:${i}`, "Does", action.view?.title ?? polarActions[action.action].description))),
      ...facts.values(),
      ...unshownFact(unshown),
    ],
    agentText: [],
    unreviewable: [],
  })
}

export const buildPolarIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: PolarDecision
  readonly gathered: GatheredIntent
  readonly credential: PolarCredential
  readonly bodyHmac: string
}): PolarIntentV3 => ({
  version: intentVersion,
  agentId: input.call.agent_id,
  ...(input.call.instance_id === undefined ? {} : { instanceId: input.call.instance_id }),
  request: { method: input.call.method, url: input.url, sentUrl: input.call.url, bodyHmac: input.bodyHmac, bodyTruncated: input.call.body_truncated },
  actions: input.decision.actions.map(({ action, mode }) => ({ action: action.action, mode, targets: action.targets })),
  facts: input.gathered.facts,
  agentText: [],
  credential: input.credential,
})

// ---------------------------------------------------------------- reading an intent

export const polarFact = (intent: PolarIntent, key: string): string | undefined => intent.facts.find((f) => f.key === `polar:${key}`)?.value

/** What the approval is headed with, `Refund 12.50 USD to Ada`. */
export const polarIntentTitle = (intent: PolarIntent): string => polarFact(intent, "title") ?? `${intent.request.method} ${intent.request.url}`

/** The title's opening words that the action's own name already says. */
const saidByAction = /^(?:Refund|Charge|Accept a dispute of) /

/** The action and what it does, `refund.create 12.50 USD to Ada`: lists show the first word on its own. */
export const polarIntentSummary = (intent: PolarIntent): string => {
  const asked = intent.actions.find((a) => a.mode === "ask")
  return asked === undefined ? polarIntentTitle(intent) : `${asked.action} ${polarIntentTitle(intent).replace(saidByAction, "")}`
}

/** The summary the agent reads: ids alone (`describePolar`). */
export const polarAgentSummary = (intent: PolarIntent): string => polarFact(intent, "summary") ?? `${intent.request.method} ${intent.request.url}`

/** What a notification says the request does, without whom it is about. */
export const polarNoticeTitle = (intent: PolarIntent): string => {
  const asked = intent.actions.find((a) => a.mode === "ask")
  return asked === undefined ? "A Polar request" : polarActions[asked.action].description
}

const toCallAction = ({ action, targets }: PolarIntentAction): PolarCallAction => ({ action, targets, unresolved: [] })

export const polarIntentActions = (intent: PolarIntent): ReadonlyArray<PolarCallAction> => intent.actions.map(toCallAction)

export const polarIntentSubject = (intent: PolarIntent): string => polarStandingDenyKey(intent.agentId, polarIntentActions(intent))

export const polarIntentMatchesCredential = (intent: PolarIntent, credential: PolarCredential): boolean => "credential" in intent && intent.credential.id === credential.id

export const polarIntentSignedActions = (intent: PolarIntent): ReadonlyArray<PolarIntentAction> => intent.actions

/** The one action the approval is about; `undefined` when several ask, which no grant or rule can answer. */
export const polarAskedAction = (intent: PolarIntent): PolarCallAction | undefined => {
  const [only, second] = intent.actions.filter((action) => action.mode === "ask")
  return only === undefined || second !== undefined ? undefined : toCallAction(only)
}

/** The customer, product and benefit as the person knows them. */
export const polarIntentNames = (intent: PolarIntent): { readonly customer?: string | undefined; readonly product?: string | undefined; readonly benefit?: string | undefined } => {
  const item = polarFact(intent, "text:item")
  const targets = polarAskedAction(intent)?.targets
  return {
    customer: polarFact(intent, "text:customer") ?? polarFact(intent, "text:email"),
    product: polarFact(intent, "text:product") ?? (targets?.product === undefined ? undefined : item),
    benefit: polarFact(intent, "text:benefit") ?? (targets?.benefit === undefined ? undefined : item),
  }
}
