/**
 * An approval group (C487): pending approvals of the same gate, agent, asked
 * action and repo, which one passkey tap approves. Each member keeps its own
 * D50 digest over its intent, no grant and its own nonce; the tap signs
 * SHA-256 of the approval group change, which names each member's id and digest in
 * order. The vault page builds the same change (`render-model.js`
 * `approvalGroupChallenge`), and `proxy/docs/vault-relay.md` §3 is the contract.
 */
import { Effect } from "effect"
import { Base64Url } from "effect/encoding"
import { sha256, utf8 } from "./digest"

/** The most approvals one group tap approves. */
export const maxGroupSize = 10

/**
 * The key two pending approvals of one gate share when one tap may approve
 * both: the agent id, the one action the intent asks for and the one repo
 * every action names; `null` for an intent that asks for no action or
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

/** One member of a group tap: its approval id and its D50 digest. */
export interface GroupMember {
  readonly id: string
  readonly digest: Uint8Array
}

/**
 * The approval group change: RFC 8785 of `{"approvals": [{"digest", "id"}, …], "kind": "approval.group"}`,
 * each digest base64url. Ids and base64url need no escape, so the members in
 * this order are the canonical form.
 */
export const approvalGroupChange = (members: ReadonlyArray<GroupMember>): string =>
  `{"approvals":[${members.map((m) => `{"digest":"${Base64Url.encode(m.digest)}","id":"${m.id}"}`).join(",")}],"kind":"approval.group"}`

/** What the group tap's passkey signs: SHA-256 of the approval group change. */
export const approvalGroupChallenge = (members: ReadonlyArray<GroupMember>): Effect.Effect<Uint8Array> => sha256(utf8(approvalGroupChange(members)))
