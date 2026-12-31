import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * An agent's requests to remove a bundle template (`docs/design/grant-bundles.md`
 * §9.4, `decisions/removal-requests.md`): each names one template version and
 * digest, and ends as removed only by a passkey-signed `bundle.remove`.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE grant_bundle_removals (
      id TEXT PRIMARY KEY,
      template_name TEXT NOT NULL,
      template_version INTEGER NOT NULL,
      template_digest TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      instance_id TEXT,
      display_hint TEXT,
      reason TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'removed', 'rejected', 'expired', 'withdrawn')),
      created_at INTEGER NOT NULL,
      deadline INTEGER NOT NULL,
      decided_at INTEGER,
      signed_by TEXT,
      signer_key TEXT,
      nonce TEXT,
      signature TEXT,
      FOREIGN KEY (template_name, template_version) REFERENCES grant_bundle_templates (name, version)
    ) STRICT
  `
  // One request per version waits for each machine session.
  yield* sql`
    CREATE UNIQUE INDEX grant_bundle_removals_one_pending
    ON grant_bundle_removals (template_name, template_version, agent_id, COALESCE(instance_id, ''))
    WHERE status = 'pending'
  `
  yield* sql`CREATE INDEX grant_bundle_removals_agent_status ON grant_bundle_removals (agent_id, status)`
  yield* sql`CREATE INDEX grant_bundle_removals_template_status ON grant_bundle_removals (template_name, template_version, status)`
})
