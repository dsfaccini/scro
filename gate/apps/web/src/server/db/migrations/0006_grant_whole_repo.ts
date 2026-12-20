import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// A grant scope states its width in `wholeRepo` (spar-05 §7). Scopes stored before
// that field get it from their targets: no targets meant the whole repo, the
// only width that left them empty then. The authorizer re-checks every grant's
// width when it covers a request, so a whole-repo scope D121 forbids covers
// nothing.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    UPDATE grants
    SET scope = json_set(scope, '$.wholeRepo', json(CASE WHEN json_extract(scope, '$.targets') = '{}' THEN 'true' ELSE 'false' END))
    WHERE json_type(scope, '$.wholeRepo') IS NULL
  `
  yield* sql`
    UPDATE approvals
    SET state = json_set(state, '$.grant.wholeRepo', json(CASE WHEN json_extract(state, '$.grant.targets') = '{}' THEN 'true' ELSE 'false' END))
    WHERE json_type(state, '$.grant') = 'object' AND json_type(state, '$.grant.wholeRepo') IS NULL
  `
})
