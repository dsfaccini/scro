import { ApprovalMessage, ContextLine, EntityChip, ExpireReason, GrantAudience, GrantLimit, maxSelectedValues, ScopeAxis, SentencePart, TurnState, ViewSection } from "@scro/core"
import { Schema } from "effect"
import { StandingDeny } from "./api"

// Request and response bodies of the approval and push API. The server decodes
// requests and the browser decodes responses with these schemas.

export { EntityChip }

export const ApprovalSummary = Schema.Struct({
  id: Schema.String,
  /** The gate whose request it is (C4). */
  gate: Schema.String,
  /** Proxy-verified immutable instance identity under the agent fleet, if any. */
  instanceId: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** Sanitized untrusted display hint (WAG nickname, sandbox_name, or local session label); display-only. */
  displayHint: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** Action and target, from `intentSummary`. Never agent-written text. */
  summary: Schema.String,
  /** Optional scro-verified target chips matching the gate's scope axes. */
  targetChips: Schema.optionalKey(Schema.Array(EntityChip)),
  /** The PR title from GitHub when the agent asked (`intentTitle`); a contributor or the agent may have written it. */
  title: Schema.NullOr(Schema.String),
  createdAt: Schema.Number,
  /**
   * The agent's request is held on this approval now. A pending approval no
   * request waits on lets the agent's next identical request through once
   * when approved.
   */
  waiting: Schema.Boolean,
  /** Optional additive approval communication metadata (ignored by older iOS clients). */
  turnState: Schema.optionalKey(TurnState),
  interactive: Schema.optionalKey(Schema.Boolean),
  hasAgentNote: Schema.optionalKey(Schema.Boolean),
  /** Optional additive high-impact cue for burst review parity. */
  highImpact: Schema.optionalKey(Schema.Boolean),
})
export type ApprovalSummary = typeof ApprovalSummary.Type

export const AgentQueue = Schema.Struct({
  agentId: Schema.String,
  /** When "deny all from this agent" ends, if it is in force. */
  blockedUntil: Schema.NullOr(Schema.Number),
  approvals: Schema.Array(ApprovalSummary),
})
export type AgentQueue = typeof AgentQueue.Type

/** A frozen branch (D176, spar-08 §2): pushes to it are denied while the PR may still merge. */
export const FrozenBranchSummary = Schema.Struct({
  /** The repo the head branch lives in. */
  repo: Schema.String,
  branch: Schema.String,
  prRepo: Schema.String,
  pr: Schema.Number,
  headSha: Schema.String,
  /** The chatops command whose bot merges, queues or approves the PR; `null` for none. */
  command: Schema.NullOr(Schema.String),
  /** The merge label whose add froze the branch; `null` for none (spar-10 §1b). */
  label: Schema.NullOr(Schema.String),
  /** GitHub's merge queue holds the PR, where auto-merge froze it. */
  mergeQueue: Schema.Boolean,
  agentId: Schema.String,
  frozenAt: Schema.Number,
  /** The agent that asked the person to unfreeze it (C229); `null` while none did. */
  unfreezeAskedBy: Schema.NullOr(Schema.String),
})
export type FrozenBranchSummary = typeof FrozenBranchSummary.Type

/**
 * Where the gate app goes once the person decides a request (C217): `next`,
 * the next request, else the approvals list; or `list`, the approvals list.
 * The gate keeps it for the person, so every device follows it.
 */
export const AfterDecision = Schema.Literals(["next", "list"])
export type AfterDecision = typeof AfterDecision.Type

/** `GET /api/settings`: the person's settings. */
export const SettingsResponse = Schema.Struct({
  afterDecision: AfterDecision,
  skipApprovalDone: Schema.Boolean,
  grantDurations: Schema.optionalKey(Schema.Array(Schema.Int)),
  agentNoteMaxChars: Schema.optionalKey(Schema.Int),
  defaultReplyTimeoutSeconds: Schema.optionalKey(Schema.Int),
  orgMaxReplyTimeoutSeconds: Schema.optionalKey(Schema.Int),
})
export type SettingsResponse = typeof SettingsResponse.Type

/** `POST /api/settings`: partial or full update of the person's settings. */
export const SettingsRequest = Schema.Struct({
  afterDecision: Schema.optional(AfterDecision),
  skipApprovalDone: Schema.optional(Schema.Boolean),
  grantDurations: Schema.optional(
    Schema.NullOr(
      Schema.Array(Schema.Int.check(Schema.isGreaterThanOrEqualTo(1), Schema.isLessThanOrEqualTo(1440))).check(
        Schema.isMinLength(1),
        Schema.isMaxLength(12),
      ),
    ),
  ),
  agentNoteMaxChars: Schema.optional(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0), Schema.isLessThanOrEqualTo(2000))),
  defaultReplyTimeoutSeconds: Schema.optional(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0), Schema.isLessThanOrEqualTo(900))),
  orgMaxReplyTimeoutSeconds: Schema.optional(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0), Schema.isLessThanOrEqualTo(900))),
})

/** The person's queue: every pending approval, grouped by agent, every agent blocked now, and every frozen branch. */
export const ApprovalQueue = Schema.Struct({
  agents: Schema.Array(AgentQueue),
  frozen: Schema.Array(FrozenBranchSummary),
  /** The vault page, where the vault lock stops every agent; `null` when scro is not told it. */
  vaultUrl: Schema.NullOr(Schema.String),
  /** Whether the person ever approved a request, of any gate: the overview asks for a backup passkey only then (F2). */
  approvedOnce: Schema.Boolean,
  afterDecision: AfterDecision,
})

export const ApprovalStatus = Schema.Literals(["pending", "approved", "denied", "expired", "settled", "withdrawn", "consumed"])
export type ApprovalStatus = typeof ApprovalStatus.Type

export const IntentChangeJson = Schema.Struct({
  label: Schema.String,
  before: Schema.NullOr(Schema.String),
  after: Schema.NullOr(Schema.String),
})

/** One grant width option 2 offers (approval-options §6.1): the grant key of the vault page's offer, and what it reaches. */
export const ForAWhileWidth = Schema.Struct({
  /** The offer's choice key, which `POST /api/approvals/choose` stores. */
  key: Schema.String,
  /** The width in two or three words, for its chip: `This branch`, `Any branch`. */
  chip: Schema.String,
  /** What the grant lets the agent do, after "may": `push to main of acme/web`. */
  reach: Schema.String,
  /** The approval sentence of this width, after the machine's name; without it the page shows `reach`. */
  parts: Schema.optionalKey(Schema.Array(SentencePart)),
  /** Always-visible scope subtitle shown under the sentence when this timed or widened width is picked. */
  scopeDetail: Schema.optionalKey(Schema.String),
  /** What still asks, one phrase each: `force pushes`. */
  stillAsks: Schema.Array(Schema.String),
  /** Optional per-width cap (e.g. `anyWorkflow` on `workflow.rerun` allows 24 h / 20 uses while other widths keep 1 h / 20). */
  cap: Schema.optionalKey(GrantLimit),
  /** Optional per-width duration choices when a width has its own cap (e.g. Hetzner `namePrefix`). */
  durations: Schema.optionalKey(Schema.Array(Schema.Int)),
  /** Optional per-width use limit when a width has its own cap. */
  uses: Schema.optionalKey(Schema.Int),
  /** Optional tone hint for warning-toned widths (e.g. Hetzner `namePrefix` paired delete). */
  tone: Schema.optionalKey(Schema.Literals(["info", "warning", "danger"])),
  /** This yes sends the request once, and then lets only what it creates be deleted, within the time (C-tracked-create-teardown). */
  teardown: Schema.optionalKey(Schema.Boolean),
  /** Proposed prefix (approved server name cut at last `-`) when this width lets the person edit a prefix. */
  prefixDefault: Schema.optionalKey(Schema.String),
  /** Approved server name that any edited prefix must match. */
  serverName: Schema.optionalKey(Schema.String),
  /** Pinned server details (e.g. `cx23, fsn1`) shown beside the warning-tone sentence. */
  pinnedDetails: Schema.optionalKey(Schema.String),
  /** Optional width-specific cap explanation when a width has its own cap (e.g. Hetzner `namePrefix`). */
  capReason: Schema.optionalKey(Schema.String),
})
export type ForAWhileWidth = typeof ForAWhileWidth.Type

/** Whether a "From now on" rule covers only the asking machine or every machine. */
export const StopAskingMachineReach = Schema.Literals(["thisMachine", "everyMachine"])
export type StopAskingMachineReach = typeof StopAskingMachineReach.Type

/** One machine-reach choice under "From now on", narrowest first (`Only <machine>`, then `Every machine`). */
export const StopAskingMachineOption = Schema.Struct({
  reach: StopAskingMachineReach,
  chip: Schema.String,
  sentence: Schema.String,
})
export type StopAskingMachineOption = typeof StopAskingMachineOption.Type

/** One reach option 3 offers: a policy change the gate builds from the classified action (approval-options §6.4, §7). */
export const StopAskingReach = Schema.Struct({
  /**
   * Which `POST /api/approvals/stop-asking` takes: on GitHub `repo`, `owner`,
   * `outsideOwners` or `listOwner`; on another gate `resource`, then
   * `account` (AWS, Cloudflare), `project` (Google Cloud), or
   * `resourceGroup` or `vault` (Azure); on Railway
   * `service`, `environment`, then `project`; on Fly.io `resource`, `app`,
   * then `org`; on Hetzner `resource`, then `namePrefix`; on Google Workspace a send's `exact` to
   * `internalDomainAnyAttachments`, or `file`, `folder`, `calendar` or
   * `action`; on Slack `conversation` or `conversationBroadcast`, then
   * `anyPublic`, or `workspace` for an action in no conversation; on Polar
   * `customer`, `product`, `benefit` or `action`.
   */
  reach: Schema.Literals([
    "repo",
    "owner",
    "outsideOwners",
    "listOwner",
    "resource",
    "namePrefix",
    "account",
    "project",
    "resourceGroup",
    "vault",
    "provider",
    "service",
    "environment",
    "app",
    "org",
    "exact",
    "exactAnyRegion",
    "exactAnyLocation",
    "baseModel",
    "baseModelAnyRegion",
    "modelFamily",
    "anyModel",
    "anyModelAnyRegion",
    "anyModelAnyLocation",
    "anyAttachments",
    "internalDomain",
    "internalDomainAnyAttachments",
    "file",
    "folder",
    "calendar",
    "action",
    "conversation",
    "conversationBroadcast",
    "anyPublic",
    "workspace",
    "customer",
    "product",
    "benefit",
  ]),
  /** The chip: `acme/web`, `all of acme`, `worker/api`, `any model, any region`. */
  chip: Schema.String,
  /** What the change lets every agent do, one sentence. */
  sentence: Schema.String,
  /** The approval sentence of this reach, after the machine's name; without it the page shows `sentence`. */
  parts: Schema.optionalKey(Schema.Array(SentencePart)),
  /** Always-visible scope subtitle shown under the sentence when this reach is picked. */
  scopeDetail: Schema.optionalKey(Schema.String),
  /** What still asks after the change, one phrase each. */
  stillAsks: Schema.optionalKey(Schema.Array(Schema.String)),
  /** What the reach covers beyond the sentence, such as a target scro could not read. */
  note: Schema.optionalKey(Schema.String),
  /** Only the person may make it (D177): the page shows the change before the vault page (§6.6). */
  highImpact: Schema.Boolean,
  /** Machine reach choices (`thisMachine` before `everyMachine`); omitted for policy edits that name no rule (e.g. `listOwner`). */
  machines: Schema.optionalKey(Schema.Array(StopAskingMachineOption)),
})
export type StopAskingReach = typeof StopAskingReach.Type

/** The newest signed grant of the same kind, kept for 7 days (approval-scopes §5). Never preselects option 2. */
export const RememberedPickHint = Schema.Struct({
  key: Schema.String,
  minutes: Schema.Int,
  uses: Schema.Int,
  kind: Schema.String,
  signedAt: Schema.Number,
})
export type RememberedPickHint = typeof RememberedPickHint.Type

/**
 * The approval page's three options (approval-options §6.1,
 * in-force-now §3.2): one sentence at three lengths; `null` when the action
 * has neither 2 nor 3.
 */
export const ApprovalOptions = Schema.Struct({
  /** Option 1: `This push only`. */
  once: Schema.String,
  /** Option 2, until a time: its kind, `Pushes to main`, to which the page adds `, until 18:40`, and its widths, narrowest first; `null` when the action gets no grant. */
  forAWhile: Schema.NullOr(
    Schema.Struct({
      label: Schema.String,
      widths: Schema.Array(ForAWhileWidth),
      /** The durations to pick from, in minutes, 4 h first when it fits. */
      durations: Schema.Array(Schema.Int),
      /** The policy's own grant durations, those over the grant cap too; absent when the policy sets none. */
      grantDurations: Schema.optionalKey(Schema.Array(Schema.Int)),
      /** The signed-in principal's saved unsigned duration shortcuts, clamped client-side to the action cap. */
      principalGrantDurations: Schema.optionalKey(Schema.Array(Schema.Int)),
      /** The grant's uses: the cap's, a runaway bound the details state. */
      uses: Schema.Int,
      /** What the uses count: `pushes`. */
      usesNoun: Schema.String,
      /** One-sentence reason recorded beside the action's grant cap. */
      capReason: Schema.optionalKey(Schema.NullOr(Schema.String)),
      /** The newest remembered grant of the same kind (7 days), if any. Never preselects option 2 (Q4 = No). */
      rememberedPick: Schema.optionalKey(Schema.NullOr(RememberedPickHint)),
      /**
       * Optional session/group/run audience when the approval carries a
       * proxy-verified `instanceId`. Orthogonal to width.
       */
      group: Schema.optionalKey(Schema.Struct({ id: Schema.String, label: Schema.String })),
      /**
       * The width the page opens with picked, at the cap: a Cloudflare
       * deploy's, tail's or D1 export's, whose later steps need the grant
       * (C351, C379), and why it opens so; `null` for "just once", as
       * everywhere else.
       */
      preselected: Schema.NullOr(Schema.Struct({ key: Schema.String, minutes: Schema.Int, why: Schema.optionalKey(Schema.String) })),
    }),
  ),
  /** Option 3, from now on: `Pushes to main, from now on`, and its reaches, narrowest first; `null` when no change would stop the asking. */
  stopAsking: Schema.NullOr(
    Schema.Struct({
      label: Schema.String,
      /** One-line summary of who and what the unpicked option covers. */
      summary: Schema.optionalKey(Schema.String),
      reaches: Schema.Array(StopAskingReach),
    }),
  ),
  /** What the person may add to the request's own target (C-observed-values); absent when nothing else is known. */
  selection: Schema.optionalKey(
    Schema.Struct({
      /** The request's own value, always part of what is picked. */
      current: Schema.String,
      currentLabel: Schema.String,
      /** One value and several, in words: `Worker`, `Workers`. */
      noun: Schema.String,
      plural: Schema.String,
      /** The width whose grant may name several, and the reach that adds one rule each. */
      width: Schema.String,
      reach: Schema.String,
      /** The most a yes names, the request's own among them. */
      max: Schema.Int,
      values: Schema.Array(Schema.Struct({ value: Schema.String, label: Schema.String, waiting: Schema.Boolean })),
    }),
  ),
  /** Optional gate-owned `ScopeAxis` descriptors, for the choices that are not offered and why. */
  scopeAxes: Schema.optionalKey(Schema.Array(ScopeAxis)),
})
export type ApprovalOptions = typeof ApprovalOptions.Type

/** `POST /api/approvals/choose`: the grant option the person picked, which the vault page preselects; `null` for approve once. */
export const ChooseRequest = Schema.Struct({
  approvalId: Schema.String,
  chosen: Schema.NullOr(
    Schema.Struct({
      width: Schema.String,
      minutes: Schema.Int,
      uses: Schema.optionalKey(Schema.Int),
      audience: Schema.optionalKey(GrantAudience),
      prefix: Schema.optionalKey(Schema.String),
      /** The values picked beside the request's own, of the ones `selection` offers. */
      selected: Schema.optionalKey(Schema.Array(Schema.String).check(Schema.isMaxLength(maxSelectedValues))),
    }),
  ),
})

/** `POST /api/approvals/stop-asking`: the draft of option 3 at one reach. */
export const StopAskingRequest = Schema.Struct({
  approvalId: Schema.String,
  reach: StopAskingReach.fields.reach,
  machine: Schema.optionalKey(StopAskingMachineReach),
  /** The values picked beside the request's own: one rule each. */
  selected: Schema.optionalKey(Schema.Array(Schema.String).check(Schema.isMaxLength(maxSelectedValues))),
})

/** `POST /api/remembered-picks/forget`: forgets one remembered pick (session-only). */
export const ForgetRememberedPickRequest = Schema.Union([
  Schema.Struct({ grantId: Schema.String }),
  Schema.Struct({ gate: Schema.String, agentId: Schema.String, kind: Schema.String }),
])

/** One active remembered pick as listed on Settings (`GET /api/remembered-picks`). */
export const RememberedPickSummary = Schema.Struct({
  gate: Schema.String,
  agentId: Schema.String,
  kind: Schema.String,
  grantId: Schema.String,
  signedAt: Schema.Number,
  minutes: Schema.Int,
  uses: Schema.Int,
  reach: Schema.String,
})
export type RememberedPickSummary = typeof RememberedPickSummary.Type

/** The draft option 3 saved, and, for a high-impact change, what the page shows before the vault page. */
export const StopAskingReply = Schema.Struct({
  draftId: Schema.String,
  vaultUrl: Schema.String,
  highImpact: Schema.Boolean,
  version: Schema.Int,
  loosening: Schema.Array(Schema.String),
  warnings: Schema.Array(Schema.String),
  /** The standing denies the change would override: the vault page refuses it until each is lifted (C273). */
  standingDenies: Schema.Array(StandingDeny),
})
export type StopAskingReply = typeof StopAskingReply.Type

/**
 * Why a pending request asks although a yes or a no of the agent came near
 * it (in-force-now §3.2), the first that holds: a grant in force that only
 * its exclusions keep out, `why` in words (`notCovered`); a grant that would
 * have covered it and ran out within the hour before it (`ranOut`); the
 * person's deny of the same request within the hour before it
 * (`deniedBefore`).
 */
export const AskContext = Schema.Union([
  Schema.Struct({ kind: Schema.Literal("notCovered"), reach: Schema.String, until: Schema.Number, why: Schema.String }),
  Schema.Struct({
    kind: Schema.Literal("ranOut"),
    reach: Schema.String,
    ended: Schema.Literals(["ran-out", "used-up"]),
    endedAt: Schema.Number,
    uses: Schema.Number,
  }),
  Schema.Struct({ kind: Schema.Literal("deniedBefore"), deniedAt: Schema.Number }),
])
export type AskContext = typeof AskContext.Type

export const ApprovalDetail = Schema.Struct({
  id: Schema.String,
  /** The gate whose request it is (C4): `github` intents render with GitHub's views, any other with `view`. */
  gate: Schema.String,
  agentId: Schema.String,
  /** Proxy-verified immutable instance identity under `agentId`, if any. */
  instanceId: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** Sanitized untrusted display hint; display-only, never matched by policy rules. */
  displayHint: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** When this instance's per-instance block ends, if one is in force. */
  instanceBlockedUntil: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  status: ApprovalStatus,
  createdAt: Schema.Number,
  /** A pending approval the agent's request is held on now. */
  waiting: Schema.Boolean,
  /** Until when the person's deny of this approval stands for the same request. */
  deniedUntil: Schema.NullOr(Schema.Number),
  /** What the person told the agent when they denied it. */
  denyReason: Schema.NullOr(Schema.String),
  /** Why it expired before its deadline: `restart`, scro restarted before the person decided (the restart check). */
  expiredBy: Schema.NullOr(ExpireReason),
  /** When the agent's block ends, if one is in force. */
  blockedUntil: Schema.NullOr(Schema.Number),
  /** The canonical intent JSON. The page renders from it and signs it. */
  intent: Schema.String,
  /** The intent in one line, the gate module's `intentSummary`. Never agent-written text. */
  summary: Schema.String,
  /** The approval sentence of the request, after the machine's name; without it the page shows the title of `view` and the summary. */
  parts: Schema.optionalKey(Schema.Array(SentencePart)),
  /** Optional scro-verified target chips matching the gate's scope axes. */
  targetChips: Schema.optionalKey(Schema.Array(EntityChip)),
  /** The gate's presenter sections over the intent: JSON Pointers the page resolves in `intent`, as the vault page does. */
  view: Schema.Array(ViewSection),
  /** Severity-tiered context lines from the gate's presenter (grouped findings, calm info stores, merged warnings). */
  context: Schema.optionalKey(Schema.Array(ContextLine)),
  /** The action a grant would cover, the vault page's grant offer's; `null` when the policy allows no grant. */
  grantAction: Schema.NullOr(Schema.String),
  /** The grant cap for the one action that needs approval; `null` when it cannot be granted. */
  grantCap: Schema.NullOr(GrantLimit),
  /** The grant widths the vault page offers, narrowest first; none when `grantCap` is `null`. */
  grantWidths: Schema.Array(Schema.String),
  /** Why the action itself gets no grant (core's `noGrantReason`); `null` when it may get one, or only the cap rules it out. */
  noGrant: Schema.NullOr(Schema.String),
  /** The three options of the approval question, while it is pending; `null` for approve once only. */
  options: Schema.NullOr(ApprovalOptions),
  /** The grant this approval created, while it is in force: what it covers, what it lets the agent do (after "may") and when it ends. */
  grant: Schema.NullOr(Schema.Struct({ id: Schema.String, text: Schema.String, reach: Schema.String, expiresAt: Schema.Number })),
  /** What let it through, after "Went through:": `your policy now allows it`, or `you allowed it for now: laptop may …`. */
  settledBy: Schema.NullOr(Schema.String),
  /** Every pending approval of this agent, this one included. */
  agentPending: Schema.Array(ApprovalSummary),
  /**
   * The approval group one passkey tap may approve (C487): this pending
   * approval's id, then the oldest others of its gate with the same agent,
   * asked action and repo, at most `maxGroupSize`; empty when none other.
   */
  group: Schema.Array(Schema.String),
  /**
   * Generalized burst batch across all gates and heterogeneous actions for the
   * same agent (`approval.batch`), high-impact members pinned to the top; empty
   * when fewer than 2 pending approvals exist for this agent.
   */
  batchIds: Schema.optionalKey(Schema.Array(Schema.String)),
  batchHasHighImpact: Schema.optionalKey(Schema.Boolean),
  batchHeterogeneous: Schema.optionalKey(Schema.Boolean),
  /**
   * A pending approval that repeats one the person approved within the hour
   * before it whose request never went through (C226, in-force-now §4.1.3):
   * that approval and when it was approved; `null` otherwise.
   */
  repeatOf: Schema.NullOr(Schema.Struct({ id: Schema.String, approvedAt: Schema.Number })),
  askContext: Schema.NullOr(AskContext),
  /** The next request (C217): this agent's oldest other pending approval, else the oldest other of any agent; `null` when none waits. */
  next: Schema.NullOr(ApprovalSummary),
  afterDecision: AfterDecision,
  /** Firsts, computed when the page loads (spar 2.3). */
  firstTime: Schema.Struct({
    /** The intent's targets the person never approved anything on before: on GitHub, its repos. */
    repos: Schema.Array(Schema.String),
    /** The agent opened no approval before this one. */
    agent: Schema.Boolean,
  }),
  /**
   * Whether the page was requested from the address the proxy process reported for
   * the agent (spar-07 H6): `host`, an address only one machine has
   * (loopback, private, IPv6); `network`, the same public IPv4 address, which
   * a phone and the agent's laptop share behind a home router; `no`.
   */
  sameAddressAsAgent: Schema.Literals(["no", "network", "host"]),
  /** What changed since the last approved intent for the same action and target. */
  previous: Schema.NullOr(
    Schema.Struct({ approvedAt: Schema.Number, changes: Schema.Array(IntentChangeJson) }),
  ),
  /** As in `ApprovalQueue`. */
  vaultUrl: Schema.NullOr(Schema.String),
  /** Optional additive approval communication fields (ignored by older iOS clients). */
  turnState: Schema.optionalKey(TurnState),
  turnCount: Schema.optionalKey(Schema.Int),
  turnDeadline: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  questionDeliveredAt: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  agentNote: Schema.optionalKey(Schema.NullOr(Schema.String)),
  interactive: Schema.optionalKey(Schema.Boolean),
  question: Schema.optionalKey(Schema.NullOr(Schema.String)),
  reply: Schema.optionalKey(Schema.NullOr(Schema.String)),
  messages: Schema.optionalKey(Schema.Array(ApprovalMessage)),
  agentNoteMaxChars: Schema.optionalKey(Schema.Int),
  defaultReplyTimeoutSeconds: Schema.optionalKey(Schema.Int),
  orgMaxReplyTimeoutSeconds: Schema.optionalKey(Schema.Int),
})
export type ApprovalDetail = typeof ApprovalDetail.Type

export const ApprovalIdRequest = Schema.Struct({ approvalId: Schema.String })

/** The longest reason a deny may carry to the agent. */
export const maxDenyReasonLength = 500

/**
 * `POST /api/approvals/deny`: the approval, optionally what to tell the agent
 * (persona-03 §7), and whether the deny stands: `standing: true` denies the
 * same request at once for `standingDenyMillis`, without asking (D208). A
 * deny without it covers this request only.
 */
export const DenyRequest = Schema.Struct({
  approvalId: Schema.String,
  reason: Schema.optionalKey(Schema.String.check(Schema.isMaxLength(maxDenyReasonLength))),
  standing: Schema.optionalKey(Schema.Boolean),
})
export const PushKey = Schema.Struct({ publicKey: Schema.String })

export const UnsubscribeRequest = Schema.Struct({ endpoint: Schema.String })

/** What a notification is about. A device may mute any kind; the ntfy topic gets every one. */
export const NoticeKind = Schema.Literals(["approval", "proposal", "lock", "token", "key", "passkey_offer", "unfreeze", "scan"])
export type NoticeKind = typeof NoticeKind.Type
export const noticeKinds: ReadonlyArray<NoticeKind> = ["approval", "proposal", "lock", "token", "key", "passkey_offer", "unfreeze", "scan"]
/** This device's subscription as scro holds it: the kinds it mutes. */
export const PushSettings = Schema.Struct({ muted: Schema.Array(NoticeKind) })
/** Sets the kinds this device, under this session, mutes. */
export const MuteRequest = Schema.Struct({ endpoint: Schema.String, muted: Schema.Array(NoticeKind) })

/** A device that gets approval notifications, as the passkeys page lists it (spar-10 §3). */
export const PushDevice = Schema.Struct({
  id: Schema.String,
  /** The browser and system its User-Agent names (`deviceName`), e.g. `Safari on iPhone`. */
  name: Schema.String,
  registeredAt: Schema.Number,
  /** The last signed-in visit of the session that registered it; it ends 30 days after. */
  seenAt: Schema.Number,
  /** The name of the passkey whose session registered it. */
  passkey: Schema.String,
  /** That session is still signed in. */
  signedIn: Schema.Boolean,
  /** This browser's session registered it: only then can this browser stop it (C272). */
  thisBrowser: Schema.Boolean,
  /** Its passkey left the list: it gets lock alerts only, until then, and then ends. */
  lockAlertsUntil: Schema.NullOr(Schema.Number),
})
export type PushDevice = typeof PushDevice.Type
export const PushDeviceList = Schema.Struct({ devices: Schema.Array(PushDevice) })
export const StopDeviceRequest = Schema.Struct({ id: Schema.String })
