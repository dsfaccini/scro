import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Adds nullable `principal_signout_epoch` to `signins` so verified sign-ins
 * snapshot the principal's sign-out epoch at verification time, ensuring a
 * sign-in verified before `endAll(principalId)` cannot mint a surviving session
 * afterward.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE signins ADD COLUMN principal_signout_epoch INTEGER`
})
