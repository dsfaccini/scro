/**
 * The gate module interface: what one gate's code supplies so the gate
 * process can run it (`gate/docs/design/scro.md` §4). The generic parts of
 * the gate process (the evaluator, grants, approvals, standing deny, the
 * intent and the authorize flow) consume it and name no service.
 *
 * A gate module supplies the vocabulary and the service's shapes:
 *
 * - `id` and `hosts`: the gate id presets name (C4) and the hosts it gates;
 * - the classifier (`classify`), which turns one authorize call into
 *   classified actions with targets, and `unclassified` for its failures;
 * - the scope type, target keys, conditions and locked actions, through
 *   `rules`, the evaluator's `PolicyRules`;
 * - the defaults: `defaultPolicy`, built from each action's default mode;
 * - the deny shape: `denyAnswer`, the body the agent's client reads;
 * - the hold and the retry: `holdMillis`, how long an ask waits for the
 *   person, and `retryRequest`, what a retry's fingerprint hashes;
 * - the resolver, optional: the `lookups` its effects require, which the
 *   edge provides through the read-through fetch; `never` for none;
 * - credential routing: `chooseCredential` among the call's candidates;
 * - grants, the intent and the re-check over its own scope and targets.
 *
 * - the presenter (`present`): labels and order for what the vault page shows
 *   of each of its ceremonies, as JSON Pointers into the signed bytes
 *   (`render-model.ts`). It never supplies a value the page shows as signed.
 *
 * Upkeep, how the classifier follows the service's API changes, is an
 * interface point with no code: each module documents it beside its
 * classifier.
 *
 * Every hook fails closed: a module that cannot classify, look up or choose
 * answers with a failure the flow turns into `deny`, never `allow`.
 */
import type { Effect } from "effect"
import type { AuthorizeRequest, DenyShape, Signing } from "./authorize-request"
import type { GrantOf, GrantScopeShape, GrantUse } from "./grant"
import type { AgentText, IntentDocument, IntentFact } from "./intent-schema"
import type { ObservableDimension } from "./observed"
import type { ClassifiedShape, DecisionOf, Loophole, PolicyRules, PolicyShape, RuleShape } from "./policy"
import type { PolicySummary, Tone, ViewItem, ViewSection } from "./render-model"

/** A gate id, as presets name it and the proxy process builds env names from it: `^[a-z][a-z0-9]{0,31}$`. */
export const gateIdPattern = /^[a-z][a-z0-9]{0,31}$/

/** The types one gate module is built on. */
export interface GateTypes {
  /** The names of the targets its classifier fills in. */
  readonly targetKey: string
  /** One classified action. */
  readonly classified: ClassifiedShape<this["targetKey"]>
  /** An action as the person signed it, in an intent or a grant check. */
  readonly signed: object
  readonly rule: RuleShape
  readonly policy: PolicyShape<this["rule"]>
  /** The credential an intent names: the candidate and what the module records about it. */
  readonly credential: { readonly id: string }
  readonly intent: object
  readonly grantScope: GrantScopeShape
  /** The grant record over `grantScope`. */
  readonly grant: GrantOf<this["grantScope"]>
  /** What the module's effects require: its resolver's lookups. */
  readonly lookups: object
  /** One edit of an agent's proposal to the module's policy. */
  readonly edit: object
}

/** What a classifier returns for one call: its canonical URL, which the intent shows, and the actions. */
export interface ClassifiedCall<C> {
  readonly url: string
  readonly actions: ReadonlyArray<C>
}

/** Why a classifier could not classify a call: `code` names the rule that fired. Never carries body content. */
export interface Unclassified {
  readonly code: string
  readonly message: string
}

/** A deny as the flow answers it: the status the agent sees and the message. */
export interface DenyReason {
  readonly status: number
  readonly message: string
}

/**
 * What a retry fingerprint hashes of a call (`callFingerprint`): the call's
 * headers and body less what the service's client fills afresh on each call,
 * such as AWS idempotency tokens or a git push's pack. `body` is `undefined`
 * when the module cannot take it out of the body, a truncated or unparsable
 * one, so the call's `body_sha256` stands: never a wider match.
 */
export interface RetryRequest {
  readonly headers: Readonly<Record<string, string>>
  readonly body: Uint8Array | undefined
}

export type CredentialChoiceOf<Cred> =
  | { readonly _tag: "Chosen"; readonly credential: Cred }
  | { readonly _tag: "Refused"; readonly message: string }

/** The request as the deny answer reads it: what the agent sent, the body gunzipped, and the call's request id and sigv4 row. */
export interface DeniedRequest {
  readonly requestId: string
  readonly method: string
  readonly url: string
  readonly body: Uint8Array
  readonly signing: Signing | null
}

/** What a module gathered for an approval: facts, agent text, documents, and why it cannot be shown, if it cannot. */
export interface GatheredIntent {
  readonly facts: ReadonlyArray<IntentFact>
  readonly agentText: ReadonlyArray<AgentText>
  /** Documents the request carries or a lookup returned, for a module whose intent keeps them. */
  readonly documents?: ReadonlyArray<IntentDocument>
  /** A deny message per unreviewable `ask` action. Any means the gate denies instead of asking. */
  readonly unreviewable: ReadonlyArray<string>
}

/** What a grant choice shows: its label and tone, and refs into the scope with its limit added. */
export interface GrantPresentation {
  readonly label: string
  readonly tone: Tone
  readonly items: ReadonlyArray<ViewItem>
}

/** The effective diff of a policy version against its baseline, as the vault page's summary shows it. */
export type PolicyChangeSummary = Omit<PolicySummary, "baseline">

/** The effective diff of a policy version, and the loosenings among it that need a loophole warning. */
export interface PolicyChangePresentation {
  readonly summary: PolicyChangeSummary
  /** Each loosening that makes an action carrying a loophole warning `allow`: its summary line and the warning. */
  readonly loopholes: ReadonlyArray<{ readonly change: string; readonly loophole: Loophole }>
  /**
   * Each rule the version adds that widens nothing but carries a loophole
   * warning of its own, such as AWS's `secretSuffixWarning`: the rule in a
   * few words and the warning. It shows before the tap, apart from the loopholes.
   */
  readonly ruleWarnings: ReadonlyArray<{ readonly change: string; readonly loophole: Loophole }>
}

/**
 * The approval renderer interface point (C12): what a gate module supplies
 * for the render model (`proxy/docs/vault-relay.md` §5). Pure: labels, order
 * and tones only, never a value the page shows as signed. The core builds the
 * envelope, adds the unsigned context and validates the result.
 */
export interface GatePresenter<T extends GateTypes> {
  /** Sections of refs into the intent, the hero first. */
  readonly approval: (intent: T["intent"]) => ReadonlyArray<ViewSection>
  /** One grant choice at `width` over `scope`, whose refs resolve once the page adds its limit. */
  readonly grant: (intent: T["intent"], width: string, scope: T["grantScope"]) => GrantPresentation
  /** The effective diff from `baseline` to `next`, loosening lines first, with its loophole warnings (`ActionMeta.loophole`). */
  readonly policyChange: (baseline: T["policy"], next: T["policy"]) => PolicyChangePresentation
  /** Views of the module's own changes, keyed by `kind`. */
  readonly changes: Readonly<Record<string, ReadonlyArray<ViewSection>>>
}

export interface GateModule<T extends GateTypes> {
  /** The gate id presets name (C4); matches `gateIdPattern`. */
  readonly id: string
  /** The hosts whose requests this gate classifies. */
  readonly hosts: ReadonlyArray<string>
  /** Every target key the classifier can fill in. */
  readonly targetKeys: ReadonlyArray<T["targetKey"]>
  /** The action table, the rule scope and the conditions, as the evaluator reads them. */
  readonly rules: PolicyRules<T["classified"], T["rule"], T["policy"], T["targetKey"]>
  /**
   * The high-cardinality dimensions whose values the gate process keeps once
   * the person endorses them (C-observed-values). Absent: none.
   */
  readonly observableDimensions?: ReadonlyArray<ObservableDimension<T["intent"], T["grantScope"], T["policy"]>>
  /** The policy before the first signed version. */
  readonly defaultPolicy: T["policy"]
  /**
   * How long an ask holds the call waiting for the person's decision. `0`
   * answers the ask refusal at once: the approval lets a later retry through.
   */
  readonly holdMillis: number
  /**
   * What the fingerprint hashes in place of `request_hash`, so a retry that
   * differs only in what its client fills per call joins and rides the same
   * approval; `undefined` keeps `request_hash`.
   */
  readonly retryRequest: (call: AuthorizeRequest) => RetryRequest | undefined

  /**
   * Whether the classifier reads a streamed call, one whose body the proxy
   * process streams after the gate decides (`proxy/docs/seam.md` §1): it then
   * allows one only on a stream route. Absent: every streamed call is denied.
   */
  readonly streamedBodies?: boolean
  /** The classifier: the call's actions under the policy in force. Fails closed. */
  readonly classify: (
    call: AuthorizeRequest,
    policy: T["policy"],
  ) => Effect.Effect<ClassifiedCall<T["classified"]>, Unclassified, T["lookups"]>
  /** The deny for a call the classifier could not classify. */
  readonly unclassified: (call: AuthorizeRequest, failure: Unclassified) => DenyReason
  /**
   * The deny message for a request the policy denies. It runs with the
   * call's lookups, so it can name why one the decision needed failed.
   */
  readonly policyDenied: (
    decision: DecisionOf<T["classified"], T["targetKey"]>,
    call: AuthorizeRequest,
  ) => Effect.Effect<string, never, T["lookups"]>
  /** One action and its target in one line, for the audit row. */
  readonly describe: (action: T["classified"]) => string
  /**
   * The deny body the agent's client reads, at most `authorizeResponseLimit`
   * bytes: a shorter deny when the message would not fit. `documentationUrl`
   * links the approval, `origin` the gate process's UI. `pendingApproval`
   * says the deny names a pending approval this call opened or joined, as
   * the ask refusal does.
   */
  readonly denyAnswer: (
    request: DeniedRequest,
    deny: DenyReason & { readonly documentationUrl: string; readonly origin: string; readonly pendingApproval: boolean },
  ) => DenyShape

  /** The candidate an `allow` names. `setup` says whether a policy version is signed yet. */
  readonly chooseCredential: (
    call: AuthorizeRequest,
    classified: ClassifiedCall<T["classified"]>,
    policy: T["policy"],
    setup: { readonly signed: boolean; readonly origin: string },
  ) => CredentialChoiceOf<T["credential"]>

  /**
   * The decision's actions with the facts the `ask` ones' exclusions name
   * looked up (approval-options §6.5), which the policy is evaluated with
   * again; absent for a module whose rules name none.
   */
  readonly askFacts?: (
    decision: DecisionOf<T["classified"], T["targetKey"]>,
  ) => Effect.Effect<ReadonlyArray<T["classified"]>, never, T["lookups"]>

  /**
   * Whether only the person may loosen what this action does (D177): the
   * ask message then says to use "Stop asking" on the approval page rather
   * than a rule handed over in text. Absent for a module that takes no
   * agent proposals.
   */
  readonly onlyThePerson?: (action: T["classified"]) => boolean

  /**
   * Lines the message of an ask that waits for the person adds below its
   * first, on why an action asks that may look like it should not, such as
   * GitHub's chatops command found only inside a longer word. Absent: none.
   */
  readonly askNotes?: (decision: DecisionOf<T["classified"], T["targetKey"]>) => ReadonlyArray<string>

  /**
   * The grant uses that turn an `ask` into an `allow`, or `undefined` when the
   * grants do not cover it. `bodyHmac` is the request's body HMAC, for a grant
   * that pins the body it was approved for; none when it could not be computed.
   */
  readonly coveringGrants: (
    policy: T["policy"],
    decision: DecisionOf<T["classified"], T["targetKey"]>,
    grants: ReadonlyArray<T["grant"]>,
    request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number; readonly bodyHmac?: string | undefined },
  ) => ReadonlyArray<GrantUse> | undefined

  /** The facts and agent text an approval shows, looked up for the decision's actions. */
  readonly gatherIntent: (
    call: AuthorizeRequest,
    decision: DecisionOf<T["classified"], T["targetKey"]>,
    policy: T["policy"],
  ) => Effect.Effect<GatheredIntent, never, T["lookups"]>
  readonly buildIntent: (input: {
    readonly call: AuthorizeRequest
    readonly url: string
    readonly decision: DecisionOf<T["classified"], T["targetKey"]>
    readonly gathered: GatheredIntent
    readonly credential: T["credential"]
    /** The body HMAC of the call's `body_sha256`, which the intent carries in its place. */
    readonly bodyHmac: string
  }) => T["intent"]
  /** The agent, actions and identifying targets an intent asks about. */
  readonly intentSubject: (intent: T["intent"]) => string
  /** The intent in one line, for the queue and notifications, and for the agent where `agentSummary` is absent. */
  readonly intentSummary: (intent: T["intent"]) => string
  /** The intent in one line for the agent, on a gate whose `intentSummary` holds what a lookup read: the policy may deny the agent that read. */
  readonly agentSummary?: (intent: T["intent"]) => string
  /**
   * Whether an approval of `intent` may let a request with `credential`
   * through: the same candidate, and whatever else the module records of it,
   * such as the AWS credential's account. False for an intent from before
   * credential choice.
   */
  readonly intentMatchesCredential: (intent: T["intent"], credential: T["credential"]) => boolean
  /** The actions as the person signed them. */
  readonly signedActions: (intent: T["intent"]) => ReadonlyArray<T["signed"]>

  /** Why the call classified again now differs from what was signed; `undefined` when it does not. */
  readonly recheck: (
    signed: ReadonlyArray<T["signed"] | T["classified"]>,
    fresh: ReadonlyArray<T["classified"]>,
  ) => string | undefined
  /** What a standing deny of these actions matches. */
  readonly standingDenyKey: (agentId: string, actions: ReadonlyArray<T["classified"]>) => string

  /** What the vault page shows of this gate's ceremonies. */
  readonly present: GatePresenter<T>
}
