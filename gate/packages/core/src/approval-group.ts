/**
 * Approval groups (C487) and generalized same-agent burst batches
 * (`approval.batch`): pending approvals of the same agent approved with one
 * passkey tap. Each member keeps its own D50 digest over its intent, no grant
 * and its own nonce; the tap signs SHA-256 of the canonical change, which
 * names each member's id and digest in order.
 *
 * - `approval.group` (C487): 2 to `maxGroupSize` homogeneous approvals (same
 *   gate, agent, asked action and repo). Kept 100% wire-compatible with
 *   existing clients and `proxy/docs/vault-relay.md` §3.
 * - `approval.batch`: 2 to `maxGroupSize` approvals of the same agent across
 *   any gate and heterogeneous actions, high-impact items pinned to the top.
 */
import { Effect } from "effect"
import { Base64Url } from "effect/encoding"
import { sha256, utf8 } from "./digest"

/** The most approvals one group or batch tap approves. */
export const maxGroupSize = 10

/** The canonical change kind signed by a multi-approval tap. */
export type ApprovalBatchKind = "approval.group" | "approval.batch"

/**
 * The key two pending approvals of one gate share when one legacy C487 tap may
 * approve both: the agent id, the one action the intent asks for and the one
 * repo every action names; `null` for an intent that asks for no action or
 * several, or names no repo or several.
 */
export const approvalGroupKey = (intent: unknown): string | null => {
  if (typeof intent !== "object" || intent === null || !("agentId" in intent) || !("actions" in intent)) return null
  const { agentId, actions } = intent
  if (typeof agentId !== "string" || !Array.isArray(actions) || actions.length === 0) return null
  const asked = new Set<string>()
  const repos = new Set<unknown>()
  for (const a of actions) {
    if (typeof a !== "object" || a === null || !("action" in a) || !("mode" in a) || !("targets" in a)) return null
    const targets = a.targets
    repos.add(typeof targets === "object" && targets !== null && "repo" in targets ? targets.repo : undefined)
    if (a.mode === "ask" && typeof a.action === "string") asked.add(a.action)
  }
  const [action] = asked
  const [repo] = repos
  if (asked.size !== 1 || repos.size !== 1 || typeof repo !== "string" || action === undefined) return null
  return JSON.stringify([agentId, action, repo])
}

/**
 * The generalized batch key for any pending approval across all gates: the
 * lowercased `agentId` from its canonical intent, or `null` when missing.
 */
export const approvalBatchKey = (intent: unknown): string | null => {
  if (typeof intent !== "object" || intent === null || !("agentId" in intent)) return null
  const { agentId } = intent
  if (typeof agentId !== "string" || agentId.trim() === "") return null
  return agentId.trim().toLowerCase()
}

/**
 * Whether every member shares the same gate and the same non-null legacy
 * `approvalGroupKey` (so `approval.group` applies).
 */
export const isHomogeneousApprovalGroup = (
  members: ReadonlyArray<{ readonly gate: string; readonly intent: unknown }>,
): boolean => {
  if (members.length < 2) return false
  let expected: string | null = null
  for (const m of members) {
    const key = approvalGroupKey(m.intent)
    if (key === null) return false
    const full = `${m.gate}\n${key}`
    if (expected === null) expected = full
    else if (expected !== full) return false
  }
  return true
}

/**
 * Returns asked action names from an intent document (or all action names when
 * no action carries `mode === "ask"`).
 */
export const intentActionNames = (intent: unknown): ReadonlyArray<string> => {
  if (typeof intent !== "object" || intent === null || !("actions" in intent)) return []
  const { actions } = intent
  if (!Array.isArray(actions)) return []
  const asked: Array<string> = []
  const all: Array<string> = []
  for (const a of actions) {
    if (typeof a !== "object" || a === null || !("action" in a) || typeof a.action !== "string") continue
    all.push(a.action)
    if ("mode" in a && a.mode === "ask") asked.push(a.action)
  }
  return asked.length > 0 ? asked : all
}

/**
 * Pins `highImpact` members to the top of a batch review list while preserving
 * ascending `createdAt` (then original order) within each tier.
 */
export const sortBatchMembers = <
  T extends { readonly id: string; readonly highImpact: boolean; readonly createdAt?: number },
>(
  members: ReadonlyArray<T>,
): ReadonlyArray<T> =>
  members
    .map((member, index) => ({ member, index }))
    .toSorted((a, b) => {
      if (a.member.highImpact !== b.member.highImpact) return a.member.highImpact ? -1 : 1
      const ta = a.member.createdAt
      const tb = b.member.createdAt
      if (ta !== undefined && tb !== undefined && ta !== tb) return ta - tb
      return a.index - b.index
    })
    .map(({ member }) => member)

/** One member of a group or batch tap: its approval id and its D50 digest. */
export interface GroupMember {
  readonly id: string
  readonly digest: Uint8Array
}

const canonicalApprovalSetChange = (kind: ApprovalBatchKind, members: ReadonlyArray<GroupMember>): string =>
  `{"approvals":[${members.map((m) => `{"digest":"${Base64Url.encode(m.digest)}","id":"${m.id}"}`).join(",")}],"kind":"${kind}"}`

/**
 * The approval group change: RFC 8785 of `{"approvals": [{"digest", "id"}, …], "kind": "approval.group"}`,
 * each digest base64url. Ids and base64url need no escape, so the members in
 * this order are the canonical form.
 */
export const approvalGroupChange = (members: ReadonlyArray<GroupMember>): string =>
  canonicalApprovalSetChange("approval.group", members)

/** What the group tap's passkey signs: SHA-256 of the approval group change. */
export const approvalGroupChallenge = (members: ReadonlyArray<GroupMember>): Effect.Effect<Uint8Array> =>
  sha256(utf8(approvalGroupChange(members)))

/**
 * The generalized burst batch change: RFC 8785 of
 * `{"approvals": [{"digest", "id"}, …], "kind": "approval.batch"}`.
 */
export const approvalBatchChange = (members: ReadonlyArray<GroupMember>): string =>
  canonicalApprovalSetChange("approval.batch", members)

/** What a generalized burst batch tap's passkey signs: SHA-256 of `approvalBatchChange`. */
export const approvalBatchChallenge = (members: ReadonlyArray<GroupMember>): Effect.Effect<Uint8Array> =>
  sha256(utf8(approvalBatchChange(members)))
