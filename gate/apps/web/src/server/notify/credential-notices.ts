/**
 * Missing policy credential notices: the gate
 * process polls the credential read every minute and notifies every device
 * once when the GitHub policy in force names a read credential or mapped
 * token that the vault does not hold, linking to the policy page's Owners
 * section (GitHub tokens). `nextCredentialNotices` decides from one poll with
 * no I/O; `policyCredentialPoller` polls and sends.
 */
import { type CredentialMap, type MissingPolicyCredential, missingPolicyCredentials } from "@scro/core/github"
import { Effect, Layer, Option, Ref, Schedule } from "effect"
import { WebConfig } from "../config"
import { PolicySource } from "../policy/source"
import { ProxyCredentials } from "../proxy-credentials"
import { pollEvery } from "./lock-alerts"
import { type Notice, Notifier } from "./notifier"

/** What the notices remember between polls, in this process only. */
export interface CredentialNoticeMemory {
  /** Missing credential ids already announced. An id that returns or leaves the policy is forgotten. */
  readonly announced: ReadonlySet<string>
}

export const initialCredentialNoticeMemory: CredentialNoticeMemory = { announced: new Set() }

export type CredentialNoticeAlert = Omit<Notice, "url" | "kind">

export interface CredentialNoticeStep {
  readonly notices: ReadonlyArray<CredentialNoticeAlert>
  readonly memory: CredentialNoticeMemory
}

const noticeText = (missing: ReadonlyArray<MissingPolicyCredential>): Pick<Notice, "title" | "body"> => {
  const [only] = missing
  if (missing.length === 1 && only !== undefined) {
    return {
      title:
        only.role === "read"
          ? "The GitHub policy's read credential is not in the vault"
          : `The GitHub policy's token for ${only.owner ?? ""} is not in the vault`,
      body: `${only.credential} is not in the vault. Update GitHub tokens on the policy page.`,
    }
  }
  return {
    title: "GitHub policy credentials are not in the vault",
    body: `${missing.map((m) => m.credential).join(", ")} are not in the vault. Update GitHub tokens on the policy page.`,
  }
}

/**
 * The notices one poll sends, and the memory after it. `held` is the GitHub
 * credential ids the vault holds now, or `None` for a failed credential read
 * (a locked vault included). A failed read sends nothing and keeps the memory.
 * Each missing credential id notifies once until it returns or leaves the
 * policy.
 */
export const nextCredentialNotices = (
  memory: CredentialNoticeMemory,
  policy: CredentialMap,
  held: Option.Option<ReadonlyArray<string>>,
): CredentialNoticeStep => {
  if (Option.isNone(held)) return { notices: [], memory }
  const missing = missingPolicyCredentials(policy, held.value)
  const missingIds = new Set(missing.map((m) => m.credential))
  const announced = new Set([...memory.announced].filter((id) => missingIds.has(id)))
  const fresh = missing.filter((m) => !announced.has(m.credential))
  if (fresh.length === 0) return { notices: [], memory: { announced } }
  for (const m of fresh) announced.add(m.credential)
  return { notices: [{ ...noticeText(fresh), waits: [] }], memory: { announced } }
}

/**
 * Production only: polls the credential read every minute, from the gate's
 * start, and notifies every device once when the GitHub policy names a
 * credential not in the vault. The memory lives in this process.
 */
export const policyCredentialPoller = Layer.effectDiscard(
  Effect.gen(function* () {
    const policies = yield* PolicySource
    const credentials = yield* ProxyCredentials
    const notifier = yield* Notifier
    const config = yield* WebConfig
    const memory = yield* Ref.make(initialCredentialNoticeMemory)
    const url = `${config.origin}/policy?section=owners`
    const poll = Effect.gen(function* () {
      const policy = yield* policies.current
      const list = yield* Effect.option(credentials.list)
      const held = Option.map(list, (items) => items.filter((c) => c.gate === "github").map((c) => c.id))
      const step = nextCredentialNotices(yield* Ref.get(memory), policy, held)
      yield* Ref.set(memory, step.memory)
      yield* Effect.forEach(step.notices, (notice) => notifier.notify({ ...notice, kind: "key", url }), { discard: true })
    })
    yield* Effect.forkScoped(poll.pipe(Effect.repeat(Schedule.spaced(pollEvery))))
  }),
)
