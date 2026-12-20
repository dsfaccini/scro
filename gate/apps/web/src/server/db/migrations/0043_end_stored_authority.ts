import { Clock, Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"

// Approvals and grants stored by an earlier scro version came from that
// version's Fly and AWS reviews, and nothing stored says which review the
// person saw. The first start of this version, before it serves, ends:
// - every pending approval, on every gate, expired `upgrade`: the request
//   asks again, and the person reviews it with this version's review;
// - every approved Fly or AWS approval the agent has not used, ended
//   `upgrade`, also one whose retry window a restart unlock would open again;
// - every live Fly or AWS grant, revoked `upgrade` with all its remaining
//   uses, whatever became of the approval that created it.
// A pending approval ends even when a decision on it is in flight: startup
// recovery acknowledges that decision and leaves the approval ended.
// Each end is audited as the start-over audits it. When any of them remains,
// the migration fails, so the gate does not start. Its migration row marks it
// done: a backup restored from before it runs it again, and a gate without it
// refuses the database.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const now = yield* Clock.currentTimeMillis
  const liveGrant = sql`gate IN ('fly', 'aws') AND expires_at > ${now} AND used < uses AND revoked_at IS NULL`

  yield* sql`
    INSERT INTO audit (at, kind, agent_id, approval_id, data)
    SELECT ${now}, 'approval.expire', agent_id, id, json_object('reason', 'upgrade', 'requestId', request_id)
    FROM approvals WHERE status = 'pending' ORDER BY created_at, rowid
  `
  yield* sql`
    UPDATE approvals
    SET status = 'expired', deadline = NULL,
        state = json_object('_tag', 'Expired', 'createdAt', json_extract(state, '$.createdAt'), 'expiredAt', ${now}, 'reason', 'upgrade')
    WHERE status = 'pending'
  `
  yield* sql`
    INSERT INTO audit (at, kind, agent_id, approval_id, data)
    SELECT ${now}, 'approval.end', agent_id, id, json_object('reason', 'upgrade')
    FROM approvals WHERE status = 'approved' AND gate IN ('fly', 'aws') ORDER BY approved_at, rowid
  `
  yield* sql`
    UPDATE approvals
    SET status = 'expired', deadline = NULL, ended_by = 'upgrade',
        state = json_object(
          '_tag', 'Expired', 'createdAt', json_extract(state, '$.createdAt'), 'expiredAt', ${now},
          'approvedAt', json_extract(state, '$.approvedAt')
        )
    WHERE status = 'approved' AND gate IN ('fly', 'aws')
  `
  yield* sql`
    INSERT INTO audit (at, kind, agent_id, grant_id, data)
    SELECT ${now}, 'grant.revoke', agent_id, id, json_object('reason', 'upgrade')
    FROM grants WHERE ${liveGrant} ORDER BY created_at, rowid
  `
  yield* sql`UPDATE grants SET revoked_at = ${now}, revoke_reason = 'upgrade' WHERE ${liveGrant}`

  const [left] = yield* Schema.decodeUnknownEffect(Schema.Tuple([Schema.Struct({ remaining: Schema.Number })]))(
    yield* sql`
      SELECT (SELECT count(*) FROM approvals WHERE status = 'pending')
           + (SELECT count(*) FROM approvals WHERE status = 'approved' AND gate IN ('fly', 'aws'))
           + (SELECT count(*) FROM grants WHERE ${liveGrant}) AS remaining
    `,
  )
  if (left.remaining > 0) {
    return yield* Effect.fail(new Error(`${left.remaining} pending approvals, or Fly or AWS approvals or grants, are still in force after the upgrade ended them`))
  }
})
