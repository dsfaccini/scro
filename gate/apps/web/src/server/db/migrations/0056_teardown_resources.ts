import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * What an approved create made, for the teardown grant its approval created
 * (C-tracked-create-teardown). Only a row in `status = 'tracked'` lets a
 * delete through, once. A created id appears at most once per gate, kind,
 * credential and partition, deleted ones included: an id a service hands out
 * twice is not a new resource. Rows stay after the delete, to link it to the
 * approval in the audit log.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE teardown_resources (
      request_id TEXT PRIMARY KEY,
      gate TEXT NOT NULL,
      grant_id TEXT NOT NULL UNIQUE REFERENCES grants (id),
      approval_id TEXT NOT NULL REFERENCES approvals (id),
      agent_id TEXT NOT NULL,
      instance_id TEXT,
      credential_id TEXT NOT NULL,
      credential_stamp TEXT NOT NULL,
      kind TEXT NOT NULL,
      partition TEXT NOT NULL,
      name TEXT,
      authorized_at INTEGER NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'tracked', 'untracked', 'deleted')),
      resource_id TEXT,
      outcome_reason TEXT,
      observed_at INTEGER,
      delete_request_id TEXT,
      deleted_at INTEGER,
      CHECK ((status IN ('tracked', 'deleted')) = (resource_id IS NOT NULL)),
      CHECK ((status = 'deleted') = (delete_request_id IS NOT NULL))
    ) STRICT
  `
  yield* sql`
    CREATE UNIQUE INDEX teardown_resources_by_resource
    ON teardown_resources (gate, kind, credential_id, partition, resource_id) WHERE resource_id IS NOT NULL
  `
})
