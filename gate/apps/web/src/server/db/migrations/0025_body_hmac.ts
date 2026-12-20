import { Clock, Effect } from "effect"
import { SqlClient } from "effect/sql"

// C86: an intent names its body by its body HMAC. A pending or approved
// approval over an intent that names it by its plain SHA-256 expires at the
// deploy: its fingerprint is unkeyed, so no retry matches it, and the vault
// page refuses to begin it. The agent's retry opens a new approval.
export default Effect.gen(function* () {
  yield* expireBeforeBodyHmac(yield* Clock.currentTimeMillis)
})

/** Expires every pending or approved approval whose intent has no `request.bodyHmac`. */
export const expireBeforeBodyHmac = (now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const stale = sql`status IN ('pending', 'approved') AND json_extract(intent, '$.request.bodyHmac') IS NULL`
    yield* sql`
      INSERT INTO audit (at, kind, agent_id, approval_id, data)
      SELECT ${now}, 'approval.expire', agent_id, id, '{"reason":"body_hmac"}' FROM approvals WHERE ${stale}
    `
    yield* sql`
      UPDATE approvals
      SET status = 'expired', deadline = NULL,
          state = json_object('_tag', 'Expired', 'createdAt', json_extract(state, '$.createdAt'), 'expiredAt', ${now})
      WHERE ${stale}
    `
  })
