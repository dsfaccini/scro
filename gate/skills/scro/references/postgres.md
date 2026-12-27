# Named PostgreSQL

With `SCRO_PROXY_PG_BROKER=on`, use `scro mcp wrap --url https://pg.scro.agent/mcp/<target_id>` (`scro pg target put --file <path>` to enroll): `SCRO_PENDING_APPROVAL` wait and retry identical args; `SCRO_PG_CONFLICT`/`SCRO_PG_PRECONDITION_FAILED`/`SCRO_OUTCOME_UNKNOWN` check status first; `SCRO_PG_TARGET_DRIFT` stop.
