import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Atomic `--replaces` supersession metadata for grant bundles:
 * - `replaces_approval_ids`: JSON array of `apr_...` IDs referenced by the proposal/activation
 * - `scope_delta_json`: cached 4-bucket `ScopeDelta` JSON computed from immutable approval intents
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`ALTER TABLE grant_bundle_proposals ADD COLUMN replaces_approval_ids TEXT`
  yield* sql`ALTER TABLE grant_bundle_proposals ADD COLUMN scope_delta_json TEXT`

  yield* sql`ALTER TABLE grant_bundle_activations ADD COLUMN replaces_approval_ids TEXT`
  yield* sql`ALTER TABLE grant_bundle_activations ADD COLUMN scope_delta_json TEXT`
})
