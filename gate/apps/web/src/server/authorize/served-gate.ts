/**
 * A gate as the gate process serves it: the gate module (`GateModule` in
 * `@scro/core`) plus what the edge supplies for it. The authorize flow
 * (`authorize.ts`) runs any `ServedGate` and names no service; each gate's
 * wiring builds one from its module and the stores that hold its records.
 *
 * The edge supplies:
 *
 * - `withLookups`: the module's resolver over the read-through fetch for a
 *   call and policy snapshot, fresh for each decision and re-check;
 * - `holdBack`: what the module checks before an `allow` and does once it
 *   is let through;
 * - the policy in force, and the policy, proposal, approval and grant
 *   stores, typed by the module's policy, edits, intent and grant scope;
 * - what the pages, the vault page and the agent API read of the gate:
 *   `pages` for approvals and grants, `policyPages` for its policy (C74).
 *
 * The gate registry (`gates.ts`) holds every served gate; the pages and the
 * vault page reach each gate's records through it.
 */
import type {
  ApprovalStateOf,
  AuthorizeRequest,
  CanonicalJsonError,
  ContextLine,
  DecisionOf,
  EditConflict,
  GateEditGuideOf,
  GateModule,
  GateTypes,
  GrantAudience,
  GrantCap,
  GrantOf,
  GrantOffer,
  Loophole,
  SelectionAxis,
  Sentence,
  ShadowedRule,
  ShadowWarning,
  TeardownCreate,
  TeardownTarget,
} from "@scro/core"
import type { DenyReasonCode } from "@scro/core/telemetry"
import type { Effect, Option, Result, Schema } from "effect"
import type { SqlClient } from "effect/sql"
import type { ApprovalStoreOf } from "../approvals/store"
import type { ProxyCredentials } from "../proxy-credentials"
import type { WebConfig } from "../config"
import type { GrantStoreOf } from "../approvals/grant-store"
import type { ProposalEvidence } from "../policy/drafts"
import type { EvidenceRefused } from "../policy/evidence"
import type { ProposalStoreOf } from "../policy/proposal-store"
import type { PolicyStoreOf } from "../policy/store"
import type { ApprovalOptions, EntityChip, StopAskingReach } from "../../lib/approval-api"
import type { EndReason } from "../../lib/now-api"

/** One approval as the store keeps it, for a module's intent `I` and grant scope `G`. */
export interface ApprovalRecordOf<I, G> {
  readonly id: string
  readonly agentId: string
  /** Proxy-verified immutable instance identity under `agentId`, if any. */
  readonly instanceId: string | null
  /** Sanitized untrusted display hint (WAG nickname, sandbox_name, or local session label); display-only. */
  readonly displayHint: string | null
  readonly fingerprint: string
  /** The module's `intentSubject` of the intent: the agent, actions and targets it asks about. */
  readonly subject: string
  /** The module's `standingDenyKey`: the agent and each action with its targets, however the request is worded; `null` on an approval stored before it. */
  readonly denyKey: string | null
  /** The canonical intent JSON. */
  readonly intentText: string
  readonly intent: I
  /** The latest proxy process request that opened or joined the approval: the vault page reads its request record. */
  readonly requestId: string
  /** The agent connection's peer IP the proxy process reported for that request, if any. */
  readonly agentAddr: string | null
  readonly state: ApprovalStateOf<G>
  /** When the person approved it, kept after it is consumed or expires. */
  readonly approvedAt: number | null
  /**
   * Until when the person's deny stands: a request with this fingerprint or
   * standing deny key is denied at once until then. `null` unless the person
   * made their deny of this approval stand; an agent block's denials end with
   * the block.
   */
  readonly deniedUntil: number | null
  /** The person denied this approval itself, not through an agent block. */
  readonly deniedByPerson: boolean
  /** What the person told the agent when they denied it; `null` when they gave no reason. */
  readonly denyReason: string | null
  /** The grant option the person picked on the approval page, which the vault page preselects; `null` for approve once. */
  readonly chosen: {
    readonly width: string
    readonly minutes: number
    readonly uses?: number | undefined
    readonly audience?: GrantAudience | undefined
    readonly prefix?: string | undefined
    /** The values picked beside the request's own, along the gate's selection axis. */
    readonly selected?: ReadonlyArray<string> | undefined
  } | null
  /** Why an approved approval ended before the agent sent its request (C226); `null` otherwise. */
  readonly endedBy: EndReason | null
}

/** Why the gate holds a request back. `reason` names it in the audit row. */
export interface HeldBack {
  readonly reason: DenyReasonCode
  readonly message: string
}

export interface ServedGate<T extends GateTypes, R> {
  readonly module: GateModule<T>
  /** Whether this gate has a signed policy page; `false` for the generic `"route"` gate whose ask rules live on vault credentials. */
  readonly hasPolicy?: boolean
  /** Runs `effect` with fresh lookups for this call and policy. */
  readonly withLookups: <A, E, R2>(
    effect: Effect.Effect<A, E, R2>,
    call: AuthorizeRequest,
    policy: T["policy"],
  ) => Effect.Effect<A, E, Exclude<R2, T["lookups"]> | R>
  /**
   * `withLookups` for the re-check before an approval lets the call through,
   * when `withLookups` may answer from an earlier call's reads. Absent:
   * `withLookups`.
   */
  readonly withFreshLookups?: <A, E, R2>(
    effect: Effect.Effect<A, E, R2>,
    call: AuthorizeRequest,
    policy: T["policy"],
  ) => Effect.Effect<A, E, Exclude<R2, T["lookups"]> | R>
  /** The policy in force: the latest signed version, or the module's default before the first. */
  readonly policy: Effect.Effect<T["policy"], never, R>
  /**
   * The policy in force as one call sees it, with the call's lookups; absent:
   * the policy in force. A failure refuses the call before classification.
   */
  readonly policyFor?: (call: AuthorizeRequest, policy: T["policy"]) => Effect.Effect<T["policy"], HeldBack, R | T["lookups"]>
  /**
   * Why no approval can let `call` through with `credential`, so its ask is
   * denied at once; `undefined`, or absent, when one can. The AWS gate's
   * names a credential the call sees unmapped, and why (spar-14 §2.1).
   */
  readonly unapprovable?: (call: AuthorizeRequest, credential: T["credential"]) => Effect.Effect<string | undefined, never, R>
  /** Whether a policy version is signed yet. */
  readonly signed: Effect.Effect<boolean, never, R>
  readonly approvals: Effect.Effect<ApprovalStoreOf<T["intent"], T["grantScope"]>, never, R>
  readonly grants: Effect.Effect<GrantStoreOf<T["grantScope"]>, never, R>
  /** The gate's signed policy versions. */
  readonly policies: Effect.Effect<PolicyStoreOf<T["policy"]>, never, R>
  /** The agents' proposals to the gate's policy. */
  readonly proposals: Effect.Effect<ProposalStoreOf<T["policy"], T["edit"]>, never, R>
  /** Expires pending and approved approvals past their deadline. */
  readonly expireOverdue: Effect.Effect<void, never, R>
  /** Expires one approval early, because what it approved changed. */
  readonly expireApproval: (record: { readonly id: string; readonly agentId: string }, reason: string) => Effect.Effect<void, never, R>
  /** Announces a new approval to the person. */
  readonly opened: (record: ApprovalRecordOf<T["intent"], T["grantScope"]>) => Effect.Effect<void, never, R>
  /** Caller-facing copy when this call cannot establish which credentials supplied an approval's stored facts. */
  readonly storedApprovalReply?: {
    readonly summary: (decision: DecisionOf<T["classified"], T["targetKey"]>) => string
    readonly changed: string
  }
  /**
   * Checks before an `allow`: a deny, or what to do once the request is let
   * through. Runs after the credential is chosen, before any ask, with the
   * call's lookups.
   */
  readonly holdBack: (
    policy: T["policy"],
    actions: ReadonlyArray<T["classified"]>,
    agentId: string,
  ) => Effect.Effect<Result.Result<Effect.Effect<void, never, R>, HeldBack>, never, R | T["lookups"]>
  /**
   * Optional hook invoked inside the SQLite write transaction when an approval
   * or grant lets a call through. Hetzner records pending `namePrefix` creates
   * here so only server IDs created under the grant can be paired-deleted.
   */
  readonly onAllow?: (input: {
    readonly call: AuthorizeRequest
    readonly decision: DecisionOf<T["classified"], T["targetKey"]>
    readonly credential: T["credential"]
    readonly approvalId?: string | undefined
    readonly grantIds?: ReadonlyArray<string> | undefined
    readonly now: number
    readonly policyVersion: number | null
  }) => Effect.Effect<void, never, R>
  /**
   * Optional hook invoked inside the SQLite write transaction after ordinary
   * grants do not cover an `ask` request and after `recheck` confirms the live
   * target. Hetzner uses this for tracked-ID paired deletes.
   */
  readonly hasPairedGrantCandidate?: (decision: DecisionOf<T["classified"], T["targetKey"]>) => boolean
  readonly tryPairedGrant?: (input: {
    readonly call: AuthorizeRequest
    readonly policy: T["policy"]
    readonly decision: DecisionOf<T["classified"], T["targetKey"]>
    readonly now: number
  }) => Effect.Effect<Option.Option<{ readonly grantId: string; readonly approvalId: string }>, never, R>
  /**
   * The gate's teardown grants (C-tracked-create-teardown); absent on a gate
   * that offers none. `created` reads a create whose one new resource scro
   * can track, `target` the one resource a delete names, and `cap` the grant
   * cap in force for that delete.
   */
  readonly teardown?: {
    readonly created: (action: T["classified"]) => TeardownCreate | undefined
    readonly target: (action: T["classified"]) => TeardownTarget | undefined
    readonly cap: (policy: T["policy"], action: T["classified"]) => GrantCap
  }
  /** What the approval pages, the vault page and the agent API read of the gate's approvals and grants. */
  readonly pages: ApprovalPages<T, R>
  /** What the policy page, the proposals pages, the vault page and the agent API read of the gate's policy. */
  readonly policyPages: PolicyPages<T>
}

/** One change between two intents of the same subject, as the approval page lists it. */
export interface IntentChangeLine {
  readonly label: string
  readonly before: string | null
  readonly after: string | null
}

/**
 * The approval and grant hooks of one gate beyond the authorize flow (C74):
 * the queue, the approval page and the vault page's approval ceremony read
 * every gate's approvals through them.
 */
export interface ApprovalPages<T extends GateTypes, R> {
  /** The canonical intent as the module's intent schema reads it. */
  readonly parseIntent: (text: string) => Result.Result<T["intent"], CanonicalJsonError>
  /** The approval state JSON over the module's grant scope. */
  readonly stateJson: Schema.Codec<ApprovalStateOf<T["grantScope"]>, string>
  /** The grant scope JSON. */
  readonly grantScopeJson: Schema.Codec<T["grantScope"], string>
  /** A title someone other than scro wrote, which the person knows the request by (a PR's); `null` for none. */
  readonly intentTitle: (intent: T["intent"]) => string | null
  /** What changed from the last approved intent of the same subject. */
  readonly intentChanges: (before: T["intent"], after: T["intent"]) => ReadonlyArray<IntentChangeLine>
  /** The vault page's grant offer for the intent under `policy`, or `null` when the policy allows no grant. */
  readonly grantOffer: (
    policy: T["policy"],
    intent: T["intent"],
    chosen?: { readonly width: string; readonly minutes: number; readonly audience?: GrantAudience | undefined; readonly prefix?: string | undefined; readonly selected?: ReadonlyArray<string> | undefined } | null,
  ) => GrantOffer | null
  /** Validates an optional person-edited prefix chosen on the approval page; returns an error message or `undefined`. */
  readonly validChosenPrefix?: (intent: T["intent"], width: string, prefix: string | undefined) => string | undefined
  /**
   * The grant the person signed as `text`, checked against `policy`: a
   * scope equal to what the module builds for its width and limit, or the
   * refusal's message. A scope that names several values of the selection
   * axis names only the request's own and `known` ones; `"committed"` for a
   * grant checked before its decision was committed, which recovery replays.
   */
  readonly checkedGrant: (policy: T["policy"], intent: T["intent"], text: string, known?: ReadonlyArray<string> | "committed") => Result.Result<T["grantScope"], string>
  /**
   * The gate's lines of the approval ceremony's unsigned context, before the
   * generic ones (firsts, the agent's block, changes since the last
   * approval): why no grant is offered, the loophole warning of the action
   * a grant would allow, and what else the gate says about the intent.
   */
  readonly approvalContext: (policy: T["policy"], intent: T["intent"], offer: GrantOffer | null) => ReadonlyArray<ContextLine>
  /**
   * For a gate whose caller mints the nonce each approval signs
   * (`../approvals/caller-nonces.ts`); absent for one whose ceremony mints
   * it. Each such approval belongs to one waiting caller, so it is signed on
   * its own, never in a group or a batch.
   */
  readonly callerNonce?: {
    /** Why this passkey may not approve the intent; `undefined` when it may. */
    readonly approverIssue: (
      policy: T["policy"],
      intent: T["intent"],
      signer: { readonly phone: boolean; readonly phonePaired: boolean },
    ) => string | undefined
    /** The unsigned context of what the caller's machine says about itself. */
    readonly hintContext: (policy: T["policy"], hint: string | undefined) => ReadonlyArray<ContextLine>
  }
  /** Why the intent's action gets no grant, when the action and not the cap rules it out; `null` otherwise. */
  readonly noGrantReason: (policy: T["policy"], intent: T["intent"]) => string | null
  /**
   * Whether the credential the intent names moved since it was asked: the
   * policy in force, or what the gate last read of it, gives it another
   * account than the intent signed (spar-14 §2.1). The vault page then
   * expires the approval instead of approving it.
   */
  readonly credentialMoved: (policy: T["policy"], intent: T["intent"]) => Effect.Effect<boolean, never, R>
  /** The targets of the intent the person never approved anything on before, for the "First time" lines. */
  readonly firstTargets: (record: ApprovalRecordOf<T["intent"], T["grantScope"]>) => Effect.Effect<ReadonlyArray<string>, never, R>
  /** What a grant covers, in one line, for the agent and the activity page. */
  readonly grantText: (scope: T["grantScope"]) => string
  /**
   * Whether `outer` covers every request `inner` covers, for the same agent
   * (in-force-now §4.2).
   */
  readonly grantContains: (outer: T["grantScope"], inner: T["grantScope"]) => boolean
  /**
   * What a grant bundle member covers, when its scope alone could read as
   * less than it reaches: the vault page says it above the tap.
   */
  readonly bundleReach?: (scope: T["grantScope"]) => string | undefined
  /**
   * Completes a grant bundle member's scope for `agentId` with what a signed
   * template cannot name because it moves, such as the key pair an AWS grant
   * keeps, or fails with why it cannot. A gate whose scopes a template
   * writes whole leaves it out.
   */
  readonly bindBundleScope?: (input: {
    readonly policy: T["policy"]
    readonly agentId: string
    readonly scope: Readonly<Record<string, unknown>>
  }) => Effect.Effect<Result.Result<Record<string, unknown>, string>, never, ProxyCredentials>
  /**
   * Whether `a` and `b` overlap on any request both would cover
   * (`approval-scopes.md` §6.5, Q7). Defaults to `grantContains(a, b)`.
   */
  readonly grantOverlaps?: (a: T["grantScope"], b: T["grantScope"]) => boolean
  /**
   * Canonical kind string for remembering a signed grant (approval-scopes §5.1):
   * `(agent, action, repo, width, kept targets excluding PR/commit)`.
   * Returns `null` when the gate does not remember this grant.
   */
  readonly rememberedKind?: (scope: T["grantScope"]) => string | null
  /**
   * Whether a remembered grant scope (with its exclusions kept) would cover
   * `intent`'s request (used to forget on deny, approval-scopes §5.3).
   */
  readonly rememberedCovers?: (policy: T["policy"], scope: T["grantScope"], intent: T["intent"], now: number) => boolean
  /** What a grant lets its agent do, after "may", for the Now page: `push to main of acme/web` (C226). */
  readonly grantReach: (scope: T["grantScope"]) => string
  /** What the intent's request does, after "may", for the Now page; `null` when the gate has no words for it. */
  readonly requestReach: (intent: T["intent"]) => string | null
  /**
   * Whether `policy` with `grants` lets every action the intent asks about
   * through without asking, judged on the stored intent and its facts:
   * what settles a waiting approval (approval-options §6.7).
   */
  readonly letsThrough: (
    policy: T["policy"],
    intent: T["intent"],
    grants: ReadonlyArray<GrantOf<T["grantScope"]>>,
    now: number,
  ) => boolean
  /**
   * What a policy version does to a yes made for the intent, judged on the
   * stored intent and its facts (in-force-now §4.4): `policy` when `policy`
   * allows the request, so the policy decides it; `forbidden` when it denies
   * the request, or no longer lets `grant` cover it, by its cap or its width;
   * `null` when the yes stays. `grant` is `null` for an approved request.
   */
  readonly policyEnds: (
    policy: T["policy"],
    intent: T["intent"],
    grant: GrantOf<T["grantScope"]> | null,
    now: number,
  ) => "policy" | "forbidden" | null
  /**
   * Why `scope`, a grant of the agent, does not cover the intent's request,
   * when only the grant's exclusions keep it out, for the approval page's
   * "Not covered by …" line (in-force-now §3.2); `null` otherwise.
   */
  readonly notCoveredBy: (scope: T["grantScope"], intent: T["intent"]) => string | null
  /** Optional scro-verified structured target chips matching the scope axes (`--ent-a-*`, `--ent-b-*`, `--ent-c-*`). */
  readonly targetChips?: (intent: T["intent"]) => ReadonlyArray<EntityChip>
  /**
   * The approval sentence of the request, after the machine's name; a gate
   * without it, or one that answers `undefined`, shows the request's title and
   * summary.
   */
  readonly requestSentence?: (intent: T["intent"]) => Sentence | undefined
  /** The approval page's three options (approval-options §6.1); `null` for approve once only. */
  readonly options: (policy: T["policy"], intent: T["intent"]) => ApprovalOptions | null
  /** The policy option 3 drafts at `reach`; `undefined` when it offers none there now. */
  readonly stopAsking: (policy: T["policy"], intent: T["intent"], reach: StopAskingReach["reach"], machine?: "thisMachine" | "everyMachine", selected?: ReadonlyArray<string>) => T["policy"] | undefined
  /** What a grant or a policy change for the intent may name beside its own target (C-observed-values); absent for a gate that offers nothing there. */
  readonly selection?: {
    /** The axis the intent's one asked action offers; `null` for none, as on a delete. */
    readonly axis: (policy: T["policy"], intent: T["intent"]) => SelectionAxis | null
    /** The `candidates` the policy lets such a grant or rule cover. */
    readonly selectable: (policy: T["policy"], intent: T["intent"], candidates: ReadonlyArray<string>) => ReadonlyArray<string>
  }
}

/** Kind of high-impact change flagged by `PolicyComparer.agentIssue`. */
export type HighImpactKind = "allow" | "gate-label" | "merge-label" | "chatops" | "chatops-scope" | "credential-map" | "grant-cap"

/**
 * A high-impact change in `next` over `inForce` (requires a single-edit
 * proposal and red confirmation before signing), or a comparison past its
 * work budget (`TooLarge`, refused).
 */
export type AgentProposalIssueOf =
  | { readonly _tag: "HighImpact"; readonly kind: HighImpactKind; readonly change: string }
  | { readonly _tag: "TooLarge" }

/**
 * The comparisons of one request, which share one work budget so an agent's
 * proposal costs the request only so much (spar-06 §1).
 */
export interface PolicyComparer<P, E> {
  /** The policy page's review of `next` against `baseline`, as JSON, and whether it loosens. */
  readonly review: (baseline: P, next: P) => { readonly loosens: boolean; readonly json: object }
  /** Why an agent may not propose `next` over `inForce`; `undefined` when it may. */
  readonly agentIssue: (inForce: P, next: P) => AgentProposalIssueOf | undefined
  /** The indexes of the edits without which `next` decides every request the same. */
  readonly noEffect: (inForce: P, next: P, edits: ReadonlyArray<E>) => ReadonlyArray<number>
}

/** The policy hooks of one gate beyond the authorize flow (C74). */
export interface PolicyPages<T extends GateTypes> {
  /** The policy as a page or the agent API sends it. */
  readonly policySchema: Schema.Codec<T["policy"], unknown>
  /** The stored policy JSON. */
  readonly policyJson: Schema.Codec<T["policy"], string>
  /** A proposal's edits as the agent sends them: 1 to 50. */
  readonly editsSchema: Schema.Codec<ReadonlyArray<T["edit"]>, unknown>
  /** The stored edits JSON. */
  readonly editsJson: Schema.Codec<ReadonlyArray<T["edit"]>, string>
  /** The policy `edits` make of `policy`, or the conflict. */
  readonly applyEdits: (policy: T["policy"], edits: ReadonlyArray<T["edit"]>) => Result.Result<T["policy"], EditConflict>
  /** Lowers a desired policy JSON document against `base` into typed proposal edits, or returns why it cannot. */
  readonly lowerDesiredPolicy: (base: T["policy"], desired: T["policy"]) => Result.Result<ReadonlyArray<T["edit"]>, string>
  /** One edit in one line, for the agent. */
  readonly editText: (edit: T["edit"]) => string
  /**
   * What `GET /v1/agent/actions?gate=` lists of the gate besides each
   * action's meta: whether an allow of it is high-impact, and one example of
   * each edit kind.
   */
  readonly agentGuide: {
    readonly highImpact: (action: T["classified"]["action"]) => boolean
    readonly edits: ReadonlyArray<GateEditGuideOf<T["edit"]>>
  }
  /** The loophole warnings the policy page shows beside `rule`, per action. */
  readonly ruleLoopholes: (rule: T["rule"]) => ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }>
  /** Rules in `policy` that can never win because an incomparable stricter rule covers them. */
  readonly shadowWarnings?: (policy: T["policy"]) => ReadonlyArray<ShadowWarning>
  /** Rules added/edited in `next` vs `baseline` that are shadowed by a stricter covering rule. */
  readonly shadowedAddedRules?: (baseline: T["policy"], next: T["policy"]) => ReadonlyArray<ShadowedRule>
  /**
   * Whether the signed policy change names the gate (`policy/sign.ts`
   * `policyChange`). GitHub's does not: it keeps the form gate D75 signed
   * before there were two gates, so its stored versions and the vectors
   * stay as they are.
   */
  readonly changeNamesGate: boolean
  /**
   * Why the person may not sign `next` as it stands, read on the service, or
   * `undefined` when they may: the AWS gate checks the account of each
   * credential map entry the policy in force does not hold (aws-gate.md §8)
   * and records what it read (C85).
   * `regions` names, by credential id, the region to check a credential in.
   */
  readonly checkDraft?: (
    inForce: T["policy"],
    next: T["policy"],
    regions: Readonly<Record<string, string>>,
  ) => Effect.Effect<string | undefined, never, WebConfig | SqlClient.SqlClient>
  /**
   * Values the policy page may suggest for the policy, read from the gate's
   * own records, such as the domain of a Google account in use. They change
   * nothing until the person signs a policy that holds them.
   */
  readonly suggestions?: Effect.Effect<ReadonlyArray<string>, never, SqlClient.SqlClient>
  /**
   * By credential id, the STS regions an AWS credential's allowlist permits for
   * account checks (`proxy/docs/seam.md` §8), read from the proxy process when
   * the vault is unlocked. Empty when unavailable.
   */
  readonly credentialRegions?: Effect.Effect<Readonly<Record<string, ReadonlyArray<string>>>, never, ProxyCredentials>
  /** Unsigned context lines the vault page shows before signing `policy`, e.g. a credential not in the vault. */
  readonly signingContext?: (policy: T["policy"]) => Effect.Effect<ReadonlyArray<ContextLine>, never, ProxyCredentials>
  /**
   * Gate-specific check on a proposal's edits beyond `applyEdits` and
   * `agentIssue`, e.g. requiring `SetReadCredential` to name a stored GitHub
   * credential id. Returns the refusal message, or
   * `undefined` when valid.
   */
  readonly checkProposal?: (
    edits: ReadonlyArray<T["edit"]>,
  ) => Effect.Effect<string | undefined, never, ProxyCredentials>
  /**
   * What the gate must verify outside the policy before `edits` of a proposal
   * by `agentId` may be proposed, signed or stored: `undefined` for edits
   * that need nothing, and a failure when it cannot verify them. The passkey
   * signs the evidence, and `policy/evidence.ts` gathers it again at finish.
   */
  readonly proposalEvidence?: (input: {
    readonly agentId: string
    readonly inForce: T["policy"]
    readonly edits: ReadonlyArray<T["edit"]>
  }) => Effect.Effect<ProposalEvidence | undefined, EvidenceRefused, ProxyCredentials | WebConfig | SqlClient.SqlClient>
  /** What `edits` change in effect beyond the policy diff, for the proposal page, read without the service. */
  readonly proposalReach?: (input: {
    readonly inForce: T["policy"]
    readonly edits: ReadonlyArray<T["edit"]>
  }) => Effect.Effect<ReadonlyArray<string>, never, ProxyCredentials>
  /** What the person's first version is reviewed against: the defaults it adopts (C17). */
  readonly firstBaseline: (draft: T["policy"]) => T["policy"]
  /** A fresh set of comparisons for one request. */
  readonly comparer: () => PolicyComparer<T["policy"], T["edit"]>
}
