# Named PostgreSQL Operations

Status: Built, default off (`SCRO_PROXY_PG_BROKER=off`).

Named PostgreSQL operations let an agent call passkey-enrolled read views and
`SECURITY DEFINER` mutation functions over remote MCP at
`https://pg.scro.agent/mcp/<target_id>` without holding database credentials,
sending raw SQL, or sharing pooled database sessions across approvals.

## Architecture

- **Proxy broker (`proxy/internal/pgbroker/`):** Enabled only when
  `SCRO_PROXY_PG_BROKER=on`. Reserves `pg.scro.agent` permanently (answers
  `503 SCRO_PG_UNAVAILABLE` when disabled or locked). Uses
  `github.com/jackc/pgx/v5 v5.13.0` (pure Go, `CGO_ENABLED=0`, no `pgxpool`).
- **Contract (`pg.target.v1`):** Stored in `state.json` under record MAC domain
  `scro/v1/pg-target`. Separates `read` and `exec` credentials and database
  roles, pins TLS `verify-full` CA SHA-256, declares `tenant_by_agent`, and
  lists bounded operations with expected owners, `SECURITY DEFINER`
  `search_path`, and `pg_get_viewdef`/`pg_get_functiondef` SHA-256 digests.
- **No-pool execution:** Every read, preflight check, receipt lookup, and
  mutation opens a fresh connection, verifies `current_user`, superuser /
  `BYPASSRLS` / cross-role membership, and catalog digests under
  `SET LOCAL search_path = pg_catalog`, executes once with strict argument and
  output-schema checks, and closes immediately. Preflight closes before calling
  the gate process.
- **Gate & receipts (`action.v1`):** `gate/packages/core/src/pg/` and
  `gate/apps/web/src/server/pg/` enforce whole-version policy pinning and
  single-use passkey approvals (zero grants for mutations). Migration
  `0054_action_executions.ts` tracks atomic single-use consumption and History
  `Executions` receipts.
- **Agent CLI:** `scro pg target put --file <path>` opens a `#pg-target=`
  enrollment offer on the vault page. `scro mcp wrap --url
  https://pg.scro.agent/mcp/<target_id>` spawns no child process and bridges
  stdio to Streamable HTTP over the proxy tunnel without reading PostgreSQL
  client environment variables; wrapped stdio child processes scrub ambient
  `PGPASSWORD`, `PGPASSFILE`, `PGSERVICEFILE`, `DATABASE_URL`, and
  `POSTGRES_URL` variables unless carrying a `scro-` placeholder.

## Refusal codes

Closed-enum safe errors returned as MCP `isError: true` with no raw SQL or
database diagnostics:

- `SCRO_PG_INVALID_REQUEST` — malformed JSON-RPC, duplicate keys, or invalid arguments
- `SCRO_PG_PERMISSION_DENIED` — caller or tenant mapping refused
- `SCRO_PG_DENIED` — policy denied the operation
- `SCRO_PENDING_APPROVAL` — mutation waits on passkey approval (`apr_…`)
- `SCRO_PG_RATE_LIMITED` — per-operation rate limit or concurrency cap reached
- `SCRO_PG_ENDPOINT_BLOCKED` — endpoint blocked by SSRF or private-network guard
- `SCRO_PG_TLS_REQUIRED` — `verify-full` TLS or pinned CA missing or invalid
- `SCRO_PG_PRECONDITION_FAILED` — preflight row missing or bound exceeded
- `SCRO_PG_CONFLICT` — stale `expected_revision`, post-hold drift, or mutation conflict status
- `SCRO_PG_TARGET_DRIFT` — owner, `search_path`, definition digest, or credential drift
- `SCRO_PG_UNAVAILABLE` — broker disabled, vault locked, deadline expired, or transport error
- `SCRO_OUTCOME_UNKNOWN` — transport interrupted after send with no receipt

## Formal verification

`verification/tla/NamedActionCommit.tla` models single-use approval
consumption, policy epoch checks, target/tenant binding, and crash recovery.
Paired schedule replays live in `gate/apps/web/src/server/pg/action-commit.test.ts`
and `proxy/internal/pgbroker/commit_replay_test.go`.
