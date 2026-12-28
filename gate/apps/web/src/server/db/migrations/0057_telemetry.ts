import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Telemetry's own state (`docs/design/telemetry.md` §3, §4). `telemetry_state`
 * holds one row: the install id and its weekly slot while telemetry is on, the
 * place a browser reported, the person's answer with the value
 * `SCRO_GATE_TELEMETRY` had then and whether the build could send, and the last counter read and lock seen.
 * `telemetry_weeks` holds each week's counts until its report is made. A
 * policy draft says whether a store choice made it.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE telemetry_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      install_id TEXT,
      slot_ms INTEGER,
      started_at INTEGER,
      place TEXT CHECK (place IN ('eu', 'outside')),
      answer TEXT CHECK (answer IN ('send', 'dont_send')),
      answered_under TEXT,
      answered_dark INTEGER CHECK (answered_dark IN (0, 1)),
      last_read TEXT,
      last_lock TEXT,
      CHECK ((install_id IS NULL) = (slot_ms IS NULL) AND (install_id IS NULL) = (started_at IS NULL)),
      CHECK ((answer IS NULL) = (answered_under IS NULL) AND (answer IS NULL) = (answered_dark IS NULL))
    ) STRICT
  `
  yield* sql`INSERT INTO telemetry_state (id) VALUES (1)`
  yield* sql`CREATE TABLE telemetry_weeks (week TEXT PRIMARY KEY, counts TEXT NOT NULL) STRICT`
  yield* sql`ALTER TABLE policy_drafts ADD COLUMN store_choice INTEGER NOT NULL DEFAULT 0 CHECK (store_choice IN (0, 1))`
})
