import { EmptyDiffReason, GrantDurationsChange, ShadowedRule, ShadowWarning } from "@scro/core"
import {
  ActionName,
  ChatopsFinding,
  ChatopsMatch,
  CredentialId,
  GrantCap,
  Mode,
  maxRejectReasonLength,
  Policy,
  ProposalChange,
  ProposalState,
  RepoName,
} from "@scro/core/github"
import { Schema } from "effect"
import { TelemetryView } from "./telemetry-api"

// Request and response bodies of the web API. The server decodes requests
// and the browser decodes responses with these schemas. The UI origin never
// calls WebAuthn: every passkey tap hands off to the vault page (C3).

/** A passkey on the proxy process's list, as the passkeys page shows it. */
export const Passkey = Schema.Struct({
  id: Schema.String,
  /** The name the person gave it on the vault page. */
  name: Schema.String,
  kind: Schema.Literals(["unlocks", "approves only"]),
  /** Whether it can sync to the person's other devices; absent when the proxy process did not record it. */
  canSync: Schema.optionalKey(Schema.Boolean),
  createdAt: Schema.String,
  /** Whether the current session signed in with this passkey. */
  current: Schema.Boolean,
  /** Optional durable principal id owning this passkey; omitted when implicit solo default. */
  principalId: Schema.optionalKey(Schema.String),
  /** Optional roles assigned to this passkey; omitted when implicit solo default. */
  roles: Schema.optionalKey(Schema.Array(Schema.String)),
})
export type Passkey = typeof Passkey.Type

/** `available` is false when the gate process cannot read the proxy process's list. */
export const PasskeyList = Schema.Struct({
  passkeys: Schema.Array(Passkey),
  available: Schema.Boolean,
  /** Optional principal id of the current session when non-default. */
  principalId: Schema.optionalKey(Schema.String),
})

/**
 * `setupRequired`: the proxy process's list holds no passkey yet, so the
 * vault page's setup comes first. `passkeysAvailable`: the gate process read
 * that list, which it cannot before the first unlock since the proxy process
 * started. `vault`: the vault's state, `null` when the gate process cannot
 * read it. `vaultUrl`: where every tap hands off to.
 */
export const SessionStatus = Schema.Struct({
  setupRequired: Schema.Boolean,
  passkeysAvailable: Schema.Boolean,
  vault: Schema.NullOr(Schema.Literals(["uninitialized", "locked", "unlocked"])),
  signedIn: Schema.Boolean,
  vaultUrl: Schema.NullOr(Schema.String),
  sessionTransport: Schema.optionalKey(Schema.Literals(["cookie", "header"])),
  proxyBuild: Schema.optionalKey(Schema.NullOr(Schema.String)),
  proxyStartedAt: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** Signed in only, and absent while telemetry needs nothing from a page. */
  telemetry: Schema.optionalKey(TelemetryView),
})
export type SessionStatus = typeof SessionStatus.Type

/** A sign-in nonce for the `#signin` hand-off; its cookie came with it. */
export const SignInStarted = Schema.Struct({ nonce: Schema.String, vaultUrl: Schema.String })
export const SignInFinishRequest = Schema.Struct({ code: Schema.String })

export const Ok = Schema.Struct({ ok: Schema.Literal(true) })

export const ApiErrorBody = Schema.Struct({ error: Schema.String })

// Policy API. `base` is the policy version a draft or proposal was made
// against, `null` for the default policy before the first signed version.

export const PolicyBase = Schema.NullOr(Schema.Int)

/** A gate's policy in force, with `policy` read by that gate's policy schema. */
export const policyInForceOf = <P extends Schema.Top>(policy: P) =>
  Schema.Struct({
    /** The gate whose policy it is. */
    gate: Schema.String,
    /** Every gate scro serves, in the order the policy page lists them. */
    gates: Schema.Array(Schema.String),
    version: PolicyBase,
    policy,
    signedAt: Schema.NullOr(Schema.Number),
    /** The credential id of the passkey that signed the version. */
    signedBy: Schema.NullOr(Schema.String),
    /** That passkey's name on the proxy process's list; `null` when the list cannot be read or no longer holds it. */
    signedByName: Schema.NullOr(Schema.String),
    /** A gate passkey signed the version in force before phase 4: the person re-signs it once on the vault page. */
    needsResign: Schema.Boolean,
    /** Values the page may suggest for this gate's policy, on a gate that has some. */
    suggestions: Schema.optionalKey(Schema.Array(Schema.String)),
    /** The names the person endorsed before, by dimension and partition, on a gate that keeps some (C-observed-values). */
    observed: Schema.optionalKey(Schema.Array(Schema.Struct({ dimension: Schema.String, partition: Schema.String, value: Schema.String }))),
    /** By credential id, the STS regions an AWS credential's allowlist permits for account checks. */
    credentialRegions: Schema.optionalKey(Schema.Record(Schema.String, Schema.Array(Schema.String))),
  })

export const PolicyInForce = policyInForceOf(Policy)
export type PolicyInForce = typeof PolicyInForce.Type

/** The gate a request is about; absent: GitHub's. */
const GateField = Schema.optionalKey(Schema.String)

/** The policy is decoded separately, with the gate's schema, so a person sees which rule is invalid. */
export const PolicyReviewRequest = Schema.Struct({ gate: GateField, base: PolicyBase, policy: Schema.Unknown })
/** A draft for the vault page to sign as the gate's version after `base`. */
export const PolicyDraftRequest = Schema.Struct({
  gate: GateField,
  base: PolicyBase,
  policy: Schema.Unknown,
  /** By credential id, the region the gate checks a new credential map entry in (AWS, aws-gate.md §8). */
  regions: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)),
  /** Set by a store choice's page: the person picked to let agents do what the key allows. Telemetry counts it once signed. */
  storeChoice: Schema.optionalKey(Schema.Literal(true)),
})
/** The draft's id, which the UI hands off as `#policy=<draftId>`. */
export const DraftCreated = Schema.Struct({ draftId: Schema.String, vaultUrl: Schema.String })

export const PolicyDiff = Schema.Struct({
  /** Too large for scro to compare rule by rule (spar-06 §1): `modes` is empty and the change counts as loosening. */
  tooLargeToCompare: Schema.Boolean,
  modes: Schema.Array(
    Schema.Struct({
      action: Schema.String,
      repo: Schema.String,
      when: Schema.Record(Schema.String, Schema.String),
      before: Mode,
      after: Mode,
      loosens: Schema.Boolean,
    }),
  ),
  grantCaps: Schema.Array(
    Schema.Struct({ action: ActionName, before: GrantCap, after: GrantCap, loosens: Schema.Boolean }),
  ),
  chatops: Schema.Array(
    Schema.Struct({
      command: Schema.String,
      before: Schema.NullOr(ActionName),
      after: Schema.NullOr(ActionName),
      beforeMatch: Schema.NullOr(ChatopsMatch),
      afterMatch: Schema.NullOr(ChatopsMatch),
      beforeWordRepos: Schema.optionalKey(Schema.Array(RepoName)),
      afterWordRepos: Schema.optionalKey(Schema.Array(RepoName)),
      loosens: Schema.Boolean,
    }),
  ),
  mergeLabels: Schema.Array(Schema.Struct({ label: Schema.String, marked: Schema.Boolean, loosens: Schema.Boolean })),
  credentials: Schema.Array(
    Schema.Struct({
      owner: Schema.NullOr(Schema.String),
      before: Schema.NullOr(Schema.String),
      after: Schema.NullOr(Schema.String),
      loosens: Schema.Boolean,
    }),
  ),
})
export type PolicyDiff = typeof PolicyDiff.Type

/** Chatops discovery: the repo whose workflow files scro reads (spar-07 H5). */
export const ChatopsDiscoveryRequest = Schema.Struct({ repo: Schema.String })
export const ChatopsDiscovery = Schema.Struct({ repo: Schema.String, findings: Schema.Array(ChatopsFinding) })
export type ChatopsDiscovery = typeof ChatopsDiscovery.Type

/**
 * A deny of the person's that stands for an hour and whose request a policy
 * version would let through (C273), as the Now page's row says it: the
 * denied approval, the agent, what the request does after "may", and when
 * the deny ends.
 */
export const StandingDeny = Schema.Struct({ approvalId: Schema.String, agentId: Schema.String, reach: Schema.String, until: Schema.Number })
export type StandingDeny = typeof StandingDeny.Type

export const PolicyReview = Schema.Struct({
  diff: PolicyDiff,
  loosens: Schema.Boolean,
  /** The first version, compared with the defaults it adopts for the owners it lists, not with the policy in force. */
  beyondDefaults: Schema.optionalKey(Schema.Boolean),
  /** The standing denies the version would override: it cannot be signed until each is lifted (C273). */
  standingDenies: Schema.Array(StandingDeny),
  /** Incomparable stricter-rule shadow warnings in the draft policy. */
  shadowWarnings: Schema.optionalKey(Schema.Array(ShadowWarning)),
  /** The grant durations the policy offers, when they change: no access changes. */
  grantDurations: Schema.optionalKey(GrantDurationsChange),
})
export type PolicyReview = typeof PolicyReview.Type

export const ProposalIdRequest = Schema.Struct({ proposalId: Schema.String })
/** Rejecting a proposal, with what the person tells the agent; the agent reads it with `scro proposals`. */
export const ProposalRejectRequest = Schema.Struct({
  proposalId: Schema.String,
  reason: Schema.optionalKey(Schema.String.check(Schema.isMaxLength(maxRejectReasonLength))),
})
/** The indexes of the proposal's edits the person accepts, ascending; absent for every edit that applies. */
const ChosenEdits = Schema.Array(Schema.Int).check(Schema.isMaxLength(50))

/** A draft of the proposal's chosen edits for the vault page to sign. */
export const ProposalDraftRequest = Schema.Struct({
  proposalId: Schema.String,
  edits: Schema.optionalKey(ChosenEdits),
})
export const ProposalReviewRequest = Schema.Struct({ proposalId: Schema.String, edits: ChosenEdits })
/** What signing the chosen edits would change, which of them change nothing, and high-impact allows requiring confirmation. */
export const ProposalEditsReview = Schema.Struct({
  review: PolicyReview,
  noEffect: Schema.Array(Schema.Int),
  inRed: Schema.Array(Schema.String),
})
export type ProposalEditsReview = typeof ProposalEditsReview.Type

export const ProposalSummary = Schema.Struct({
  id: Schema.String,
  /** The gate whose policy it changes. */
  gate: Schema.String,
  agentId: Schema.String,
  /** Written by the agent. Invisible characters are stripped; render it as untrusted text. */
  reason: Schema.String,
  state: ProposalState,
  /** Open, but made against an older version than the one in force. */
  stale: Schema.Boolean,
})
export type ProposalSummary = typeof ProposalSummary.Type

/** Every gate's proposals, newest first. */
export const ProposalList = Schema.Struct({ proposals: Schema.Array(ProposalSummary) })

export const ProposalDetail = Schema.Struct({
  version: PolicyBase,
  proposal: Schema.Struct({ ...ProposalSummary.fields, edits: ProposalChange }),
  /** What signing would change, while the proposal is open and not stale. */
  review: Schema.NullOr(PolicyReview),
  /** The edits, by index, without which the policy would decide every request the same. */
  noEffect: Schema.Array(Schema.Int),
  /** High-impact allows in the review that require the person's explicit confirmation before signing. */
  inRed: Schema.Array(Schema.String),
  /** The edits, by index, that no longer apply to the policy in force after a rebase, and why. */
  conflicts: Schema.Array(Schema.Struct({ edit: Schema.Int, message: Schema.String })),
})
export type ProposalDetail = typeof ProposalDetail.Type

export const CredentialCheckRequest = Schema.Struct({ credential: CredentialId })
/**
 * Whether the proxy process answered a read with the credential: `ok` with the token's
 * GitHub user; `unknown` for a wrong id, a credential not for scro or a
 * locked vault; `no-broker` when scro reads nothing through the proxy process.
 */
export const CredentialCheck = Schema.Union([
  Schema.Struct({ status: Schema.Literal("ok"), login: Schema.String }),
  Schema.Struct({ status: Schema.Literals(["unknown", "no-broker"]) }),
])
export type CredentialCheck = typeof CredentialCheck.Type
/**
 * Credential ids scro knows: the proxy process's GitHub credentials, its
 * read-through credential and every one an allow named; and the display
 * label of each the proxy process names one for (C149), a note shown beside
 * its id that decides nothing.
 */
export const KnownCredentials = Schema.Struct({
  known: Schema.Array(Schema.String),
  labels: Schema.Record(Schema.String, Schema.String),
  /** GitHub credential ids the vault holds now, sorted; `null` when the credential read failed (e.g. vault locked). */
  held: Schema.optionalKey(Schema.NullOr(Schema.Array(Schema.String))),
})
export type KnownCredentials = typeof KnownCredentials.Type

/** `GET /api/cloudflare/accounts`: a Cloudflare key in the vault and the accounts its token reaches (C365). */
export const CloudflareAccounts = Schema.Struct({
  credential: Schema.Struct({ id: Schema.String, label: Schema.String }),
  accounts: Schema.Array(Schema.Struct({ id: Schema.String, name: Schema.String })),
})
export type CloudflareAccounts = typeof CloudflareAccounts.Type

/** A loophole warning as a review line carries it. */
const ReviewLoophole = Schema.Struct({
  action: Schema.String,
  loophole: Schema.Struct({ risk: Schema.String, narrower: Schema.optionalKey(Schema.String) }),
})

/**
 * The review of a draft of another gate's policy than GitHub's: its
 * effective diff as change lines, loosening first, each loosening that makes
 * an action carrying a loophole warning `allow` with that warning.
 */
export const GateReview = Schema.Struct({
  loosens: Schema.Boolean,
  /** Too large for scro to compare rule by rule: the change counts as loosening. */
  tooLarge: Schema.Boolean,
  lines: Schema.Array(Schema.Struct({ text: Schema.String, loosens: Schema.Boolean, loopholes: Schema.Array(ReviewLoophole) })),
  /** Each rule the draft adds that widens nothing but carries its own loophole warning: the rule in a few words and the warning. */
  ruleWarnings: Schema.Array(Schema.Struct({ change: Schema.String, loophole: ReviewLoophole.fields.loophole })),
  /** Incomparable stricter-rule shadow warnings in the draft policy (`#158`). */
  shadowWarnings: Schema.optionalKey(Schema.Array(ShadowWarning)),
  /** Why an empty effective diff (`lines.length === 0 && !tooLarge`) changes nothing (`#159`). */
  emptyReason: Schema.optionalKey(EmptyDiffReason),
  /** Added/edited rules shadowed by a stricter covering rule when not already listed in `shadowWarnings`. */
  shadowedRules: Schema.optionalKey(Schema.Array(ShadowedRule)),
  beyondDefaults: Schema.optionalKey(Schema.Boolean),
  /** The grant durations the policy offers, when they change: no access changes. */
  grantDurations: Schema.optionalKey(GrantDurationsChange),
})
export type GateReview = typeof GateReview.Type

/** `ProposalDetail` for another gate's proposal than GitHub's: its edits in the gate's words, its review in `GateReview`'s. */
export const GateProposalDetail = Schema.Struct({
  version: PolicyBase,
  proposal: Schema.Struct({ ...ProposalSummary.fields, edits: Schema.Array(Schema.Unknown) }),
  /** Each edit in one line. */
  editLines: Schema.Array(Schema.String),
  review: Schema.NullOr(GateReview),
  noEffect: Schema.Array(Schema.Int),
  inRed: Schema.Array(Schema.String),
  conflicts: Schema.Array(Schema.Struct({ edit: Schema.Int, message: Schema.String })),
})
export type GateProposalDetail = typeof GateProposalDetail.Type

/** The edits review of another gate's proposal. */
export const GateProposalEditsReview = Schema.Struct({
  review: GateReview,
  noEffect: Schema.Array(Schema.Int),
  inRed: Schema.Array(Schema.String),
})

/** Just the gate a reply names, to pick the schema that reads the rest. */
export const GateOf = Schema.Struct({ gate: Schema.String })
