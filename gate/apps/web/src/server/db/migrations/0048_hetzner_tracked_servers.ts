import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Tracks Hetzner Cloud server IDs positively observed created under a
 * `namePrefix` grant. Only rows in `status = 'tracked'` linked to an active,
 * unrevoked, unexpired grant may authorize paired `server.delete` calls.
 * Rows persist after deletion for audit linkage from approval to delete.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE hetzner_grant_servers (
      request_id TEXT PRIMARY KEY,
      grant_id TEXT NOT NULL REFERENCES grants (id),
      approval_id TEXT NOT NULL REFERENCES approvals (id),
      agent_id TEXT NOT NULL,
      instance_id TEXT,
      credential_id TEXT NOT NULL,
      prefix TEXT NOT NULL,
      requested_name TEXT NOT NULL,
      pinned_server_type TEXT,
      pinned_location TEXT,
      pinned_location_kind TEXT CHECK (pinned_location_kind IS NULL OR pinned_location_kind IN ('location', 'datacenter')),
      authorized_at INTEGER NOT NULL,
      policy_version INTEGER,
      status TEXT NOT NULL CHECK (status IN ('pending', 'tracked', 'ambiguous', 'deleted')),
      server_id TEXT,
      observed_name TEXT,
      observed_server_type TEXT,
      observed_location TEXT,
      observed_created_at INTEGER,
      observed_at INTEGER,
      outcome_status INTEGER,
      outcome_reason TEXT,
      delete_request_id TEXT,
      deleted_at INTEGER
    ) STRICT
  `

  yield* sql`CREATE UNIQUE INDEX hetzner_grant_servers_active_id ON hetzner_grant_servers (server_id) WHERE status = 'tracked'`
  yield* sql`CREATE INDEX hetzner_grant_servers_grant_status ON hetzner_grant_servers (grant_id, status)`
  yield* sql`CREATE INDEX hetzner_grant_servers_agent ON hetzner_grant_servers (agent_id, status)`
})
