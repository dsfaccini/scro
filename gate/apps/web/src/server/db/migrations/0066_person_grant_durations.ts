import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Adds unsigned per-principal approval duration shortcuts to `person_settings`.
 * NULL means the principal has not customized shortcuts and falls back to the
 * standard defaults without affecting signed policy `grantDurations`.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    ALTER TABLE person_settings
    ADD COLUMN grant_durations_json TEXT
    CHECK (grant_durations_json IS NULL OR (json_valid(grant_durations_json) AND json_type(grant_durations_json) = 'array'))
  `
})
