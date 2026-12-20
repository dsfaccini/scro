/**
 * Per-agent rate limits on the agent API (spar-06 §4a, §5a). Each agent has a
 * bucket for every call and a smaller one for `can`, whose lookups spend the
 * broker's fetch budget that the authorizer's own lookups need. Buckets live
 * in memory, one per agent the proxy process signed for, and refill evenly over a
 * minute.
 */
import { Clock, Context, Effect, Layer } from "effect"
import { ApiError } from "../http"

/** Calls an agent may make per minute, in a burst or spread out. */
export const agentCallsPerMinute = { call: 120, can: 30 } as const

export type AgentCallKind = keyof typeof agentCallsPerMinute

const minuteMillis = 60_000

interface Bucket {
  tokens: number
  at: number
}

export class AgentRateLimits extends Context.Service<
  AgentRateLimits,
  {
    /** Spends one call of `kind` for `agentId`, or fails with 429 when its bucket is empty. */
    take(agentId: string, kind: AgentCallKind): Effect.Effect<void, ApiError>
  }
>()("@scro/web/server/agent/rate-limit/AgentRateLimits") {
  static readonly layer = Layer.sync(AgentRateLimits, () => {
    const buckets = new Map<string, Bucket>()
    const take = (agentId: string, kind: AgentCallKind) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        const capacity = agentCallsPerMinute[kind]
        const key = `${kind}:${agentId}`
        const bucket = buckets.get(key) ?? { tokens: capacity, at: now }
        bucket.tokens = Math.min(capacity, bucket.tokens + ((now - bucket.at) * capacity) / minuteMillis)
        bucket.at = now
        buckets.set(key, bucket)
        if (bucket.tokens < 1) {
          const wait = Math.ceil(((1 - bucket.tokens) * minuteMillis) / capacity / 1000)
          return yield* new ApiError({
            status: 429,
            message: `This agent made more than ${capacity} ${kind === "can" ? "dry runs" : "calls"} in a minute. Try again in ${wait} s.`,
          })
        }
        bucket.tokens -= 1
      })
    return AgentRateLimits.of({ take })
  })
}
