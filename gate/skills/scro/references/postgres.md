# Named PostgreSQL

`SCRO_PROXY_PG_BROKER=on` is a proxy-process setting (not an agent-shell variable). Enroll a target with `scro pg target put --file <path>` and connect with `scro mcp wrap --name <server> --url https://pg.scro.agent/mcp/<target_id>`.

scro holds a request for up to 50 seconds while the person decides. Manage policy with `--gate pg`.

- `SCRO_PENDING_APPROVAL`: run `scro approval wait <approval-id>` and retry with identical arguments once approved.
- `SCRO_PG_CONFLICT`, `SCRO_PG_PRECONDITION_FAILED`, `SCRO_OUTCOME_UNKNOWN`: check status before retrying.
- `SCRO_PG_TARGET_DRIFT`: stop and tell the person.
