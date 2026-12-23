/**
 * Actions and policy floor for the named PostgreSQL operations gate (`pg`).
 *
 * - `pg.read` defaults to `allow` for operations pinned in the signed policy
 *   and allows bounded grants up to 8 h / 5,000 uses.
 * - `pg.mutation` defaults to `ask` with `grantCap: "none"`. Standing `allow`
 *   rules for `pg.mutation` are rejected by the policy schema floor so every
 *   mutation requires a fresh WebAuthn passkey tap.
 */
import type { GrantLimit } from "../grant"
import type { ActionMeta } from "../policy"

export const pgGateId = "pg"

export type PgActionName = "pg.read" | "pg.mutation"

export type PgConditionKey = "targetId" | "operationId"
export type PgActionMeta = ActionMeta<PgConditionKey>

const limit = (minutes: number, uses: number): GrantLimit => ({ minutes, uses })

export const pgActions: Readonly<Record<PgActionName, PgActionMeta>> = {
  "pg.read": {
    description: "Run a pinned read-only named PostgreSQL operation",
    defaultMode: "allow",
    grantCap: limit(8 * 60, 5_000),
    locked: false,
    conditions: ["targetId", "operationId"],
    capReason: "Read grants are capped at 8 hours and 5,000 uses.",
  },
  "pg.mutation": {
    description: "Run a pinned single-use named PostgreSQL mutation (passkey required every time)",
    defaultMode: "ask",
    grantCap: "none",
    locked: false,
    conditions: ["targetId", "operationId"],
    loophole: {
      risk: "Every PostgreSQL mutation requires a fresh WebAuthn passkey tap and cannot use a standing allow rule or grant.",
    },
    capReason: "Mutations never issue repeat or timed grants.",
  },
}

export const pgActionNames: ReadonlyArray<PgActionName> = ["pg.read", "pg.mutation"]

export const pgHosts: ReadonlyArray<string> = ["pg.scro.agent"]
