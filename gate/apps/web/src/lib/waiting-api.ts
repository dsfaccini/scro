import { ScopeDelta } from "@scro/core"
import { Schema } from "effect"
import { ApprovalSummary, FrozenBranchSummary } from "./approval-api"
import { UpdateNotice } from "./update-check-api"

// The waiting list (docs/reviews/waiting-items-audit-2026-11-27.md §4, C253):
// every item that waits for the person, of every kind. The app badge, the
// count on the Now icon, the Now page's Waiting for you and the overview's
// count come from it. The server encodes and the browser decodes these.

/**
 * Each item's members: its waiting id, which names it in a notice's `waits`
 * and in the sweep, the agent it is about (`null` for the vault's), and when
 * it began, in milliseconds, which orders the list.
 */
const item = { id: Schema.String, agentId: Schema.NullOr(Schema.String), at: Schema.Number }

/** What locked a vault the person did not lock: its window's end, a planned upgrade, an unexpected start, a failed write. */
export const WaitingLock = Schema.Literals(["window", "start", "upgrade", "error"])

export const WaitingItem = Schema.Union([
  /** The kind name `approval` must not change: released apps read it to know which waiting rows name approvals. */
  Schema.Struct({ kind: Schema.Literal("approval"), ...item, approval: ApprovalSummary }),
  Schema.Struct({ kind: Schema.Literal("proposal"), ...item, proposalId: Schema.String, gate: Schema.String }),
  /** A credential offer from `scro key add`, or a batch from `scro key add-batch`; `sender` is its token label, else its agent id. */
  Schema.Struct({
    kind: Schema.Literal("offer"),
    ...item,
    offerId: Schema.String,
    title: Schema.String,
    batch: Schema.Boolean,
    sender: Schema.String,
    code: Schema.String,
    expiresAt: Schema.Number,
  }),
  /** A passkey offer the vault page shows, on a vault with passkey offers on; its name stays on the vault page. */
  Schema.Struct({ kind: Schema.Literal("passkey_offer"), ...item, offerId: Schema.String, code: Schema.String, expiresAt: Schema.Number }),
  /** A machine enrollment offer from `scro setup forwarder --enroll`; code-first (C-offer-code-first). */
  Schema.Struct({
    kind: Schema.Literal("machine_offer"),
    ...item,
    offerId: Schema.String,
    code: Schema.String,
    keyTier: Schema.Literals(["secure_enclave", "tpm2", "forwarder"]),
    expiresAt: Schema.Number,
  }),
  /** A credential request from `scro key request`, `scro key names`, or `scro key rules propose`. */
  Schema.Struct({
    kind: Schema.Literal("request"),
    ...item,
    requestId: Schema.String,
    title: Schema.String,
    /** A names request from `scro key names`: new placeholder names for a stored key. */
    names: Schema.Boolean,
    /** A rules request from `scro key rules propose`: proposed allow/ask/deny rule changes for a stored key. */
    rules: Schema.optionalKey(Schema.Boolean),
    /** A delete request from `scro key delete`: a stored key to delete for good. */
    delete: Schema.optionalKey(Schema.Boolean),
    /** A change-by-ids request from `scro key request ID... [--release ...]` (docs/design/credential-prompts.md §5.2). */
    change: Schema.optionalKey(Schema.Struct({ add: Schema.Int, remove: Schema.Int })),
    expiresAt: Schema.Number,
  }),
  /** A frozen branch an agent asked the person to unfreeze (C229). */
  Schema.Struct({ kind: Schema.Literal("unfreeze"), ...item, freeze: FrozenBranchSummary }),
  /** An agent's pending audit export request (`decisions/audit-export.md`). */
  Schema.Struct({
    kind: Schema.Literal("audit_export"),
    ...item,
    exportId: Schema.String,
    instanceId: Schema.NullOr(Schema.String),
    displayHint: Schema.NullOr(Schema.String),
    reason: Schema.String,
    allMachines: Schema.Boolean,
    expiresAt: Schema.Number,
  }),
  /** A pending grant bundle template proposal (`docs/design/grant-bundles.md`). */
  Schema.Struct({
    kind: Schema.Literal("bundle_template"),
    ...item,
    proposalId: Schema.String,
    name: Schema.String,
    baseVersion: Schema.NullOr(Schema.Int),
    memberCount: Schema.Int,
    gates: Schema.Array(Schema.String),
    highImpact: Schema.Boolean,
    displayHint: Schema.NullOr(Schema.String),
    replacesApprovalIds: Schema.optionalKey(Schema.Array(Schema.String)),
    scopeDelta: Schema.optionalKey(ScopeDelta),
  }),
  /** A pending grant bundle activation request (`docs/design/grant-bundles.md`). */
  Schema.Struct({
    kind: Schema.Literal("bundle_activate"),
    ...item,
    activationId: Schema.String,
    templateName: Schema.String,
    templateVersion: Schema.Int,
    memberCount: Schema.Int,
    gates: Schema.Array(Schema.String),
    highImpact: Schema.Boolean,
    displayHint: Schema.NullOr(Schema.String),
    replacesApprovalIds: Schema.optionalKey(Schema.Array(Schema.String)),
    scopeDelta: Schema.optionalKey(ScopeDelta),
  }),
  /** An agent's pending request to remove a bundle template (`docs/design/grant-bundles.md`). */
  Schema.Struct({
    kind: Schema.Literal("bundle_remove"),
    ...item,
    removalId: Schema.String,
    templateName: Schema.String,
    templateVersion: Schema.Int,
    /** The agent's words. */
    reason: Schema.String,
    /** The active bundles the removal ends. */
    activeCount: Schema.Int,
    displayHint: Schema.NullOr(Schema.String),
  }),
  /** A capability token at an expiry alert, or expired. `label` is `""` for none. */
  Schema.Struct({
    kind: Schema.Literal("token"),
    ...item,
    tokenId: Schema.String,
    label: Schema.String,
    expiresAt: Schema.Number,
  }),
  Schema.Struct({
    kind: Schema.Literal("locked"),
    ...item,
    lockedBy: WaitingLock,
    since: Schema.Number,
    upgradeVersion: Schema.optionalKey(Schema.String),
  }),
  /** The vault's window ends within the hour. */
  Schema.Struct({ kind: Schema.Literal("window"), ...item, endsAt: Schema.Number }),
  /** The gate cannot reach the proxy process, since `since`. */
  Schema.Struct({ kind: Schema.Literal("unreachable"), ...item, since: Schema.Number }),
])
export type WaitingItem = typeof WaitingItem.Type
export type WaitingKind = WaitingItem["kind"]

/** A proxy read the list could not make: its kinds are left out. */
export const WaitingSource = Schema.Literals(["vault", "keys", "tokens"])
export type WaitingSource = typeof WaitingSource.Type

/** `GET /api/waiting`. */
export const WaitingReply = Schema.Struct({
  /** How many items wait: what the badge and the Now icon show. */
  count: Schema.Int,
  /** Vault items first, then by agent, the agent of the oldest item first, each agent's oldest first. */
  items: Schema.Array(WaitingItem),
  unread: Schema.Array(WaitingSource),
  /**
   * The waiting ids of states that hold without waiting, whose notices stay
   * until they pass: a lock the person made (C253).
   */
  holding: Schema.Array(Schema.String),
  /**
   * Active self-hosted update notice, carried outside `items` so older native
   * apps never render an unknown waiting kind. Omitted or `null` when no
   * update is available, checks are disabled, or a routine update was dismissed.
   */
  updateNotice: Schema.optionalKey(Schema.NullOr(UpdateNotice)),
})
export type WaitingReply = typeof WaitingReply.Type

/** What every push carries for the badge and the sweep: the count and the waiting ids, at most `pushWaitingIdsBytes` of them. */
export const PushWaiting = Schema.Struct({
  count: Schema.Int,
  /** Every item's waiting id and every `holding` one, in list order. */
  ids: Schema.Array(Schema.String),
  unread: Schema.Array(WaitingSource),
  /** `ids` was cut to fit the push: the sweep then closes nothing. */
  partial: Schema.Boolean,
})
export type PushWaiting = typeof PushWaiting.Type

/** The kinds whose item ends once the person viewed it (C253): no agent waits on them. */
export const viewedKinds: ReadonlyArray<WaitingKind> = ["token", "window"]

/** `POST /api/waiting/seen`: the waiting ids of the rows the person viewed. */
export const SeenRequest = Schema.Struct({ ids: Schema.Array(Schema.String).check(Schema.isMaxLength(50)) })

/** What the list orders and filters by: every item has it. */
export interface Entry {
  readonly id: string
  readonly kind: WaitingKind
  readonly agentId: string | null
  readonly at: number
}

const vaultKinds: ReadonlyArray<WaitingKind> = ["unreachable", "locked", "window", "passkey_offer", "machine_offer"]

/**
 * The list's order: the vault's items first, then by agent, the agent of the
 * oldest item first, and each agent's items oldest first. Leaves out each
 * item of a kind that ends once viewed whose id is in `seen`. Pure.
 */
export const orderWaiting = <T extends Entry>(items: ReadonlyArray<T>, seen: ReadonlySet<string>): ReadonlyArray<T> => {
  const shown = items.filter((item) => !(viewedKinds.includes(item.kind) && seen.has(item.id)))
  const vault = shown.filter((item) => vaultKinds.includes(item.kind))
  const rest = shown.filter((item) => !vaultKinds.includes(item.kind)).toSorted((a, b) => a.at - b.at)
  const oldest = new Map<string, number>()
  for (const item of rest) if (!oldest.has(item.agentId ?? "")) oldest.set(item.agentId ?? "", oldest.size)
  const byAgent = rest.toSorted((a, b) => (oldest.get(a.agentId ?? "") ?? 0) - (oldest.get(b.agentId ?? "") ?? 0) || a.at - b.at)
  return [...vault.toSorted((a, b) => vaultKinds.indexOf(a.kind) - vaultKinds.indexOf(b.kind)), ...byAgent]
}

/** A token's stage: the shortest expiry alert its time reached, in seconds, or `expired`. */
export type TokenStage = number | "expired"

/** Each kind's waiting id. */
export const waitingId = {
  approval: (id: string) => `approval:${id}`,
  proposal: (id: string) => `proposal:${id}`,
  offer: (id: string) => `offer:${id}`,
  passkeyOffer: (id: string) => `passkey-offer:${id}`,
  machineOffer: (id: string) => `machine-offer:${id}`,
  request: (id: string) => `request:${id}`,
  unfreeze: (f: { readonly prRepo: string; readonly pr: number; readonly frozenAt: number }) => `unfreeze:${f.prRepo}#${f.pr}@${f.frozenAt}`,
  auditExport: (id: string) => `audit-export:${id}`,
  bundleTemplate: (id: string) => `bundle-template:${id}`,
  bundleActivate: (id: string) => `bundle-activate:${id}`,
  bundleRemove: (id: string) => `bundle-remove:${id}`,
  token: (token: { readonly id: string; readonly expires_at: string }, stage: TokenStage) => `token:${token.id}@${token.expires_at}:${stage}`,
  locked: (since: string) => `vault:locked@${since}`,
  window: (endsAt: string) => `vault:window@${endsAt}`,
  unreachable: (since: number) => `vault:unreachable@${since}`,
}
