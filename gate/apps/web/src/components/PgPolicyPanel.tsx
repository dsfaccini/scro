import { useState } from "react"
import type { PgTargetPin } from "@scro/core/pg"
import { DraftCreated } from "../lib/api"
import { postJson } from "../lib/client"

export interface EnrolledPgTargetSummary {
  readonly target_id: string
  readonly target_revision: number
  readonly environment: string
  readonly endpoint: {
    readonly host: string
    readonly port: number
    readonly database: string
    readonly allow_private_endpoint: boolean
  }
  readonly tls_ca_sha256: string
  readonly principals: {
    readonly read_credential_id: string
    readonly read_db_user: string
    readonly exec_credential_id: string
    readonly exec_db_user: string
  }
  readonly contract_sha256: string
  readonly operations: ReadonlyArray<{
    readonly operation_id: string
    readonly kind: "read" | "mutation"
    readonly sql_revision: string
    readonly expected_object_sha256: string
    readonly op_sha256: string
  }>
}

export function PgPolicyPanel({
  targets,
  onPinned,
}: {
  readonly targets: ReadonlyArray<EnrolledPgTargetSummary>
  readonly onPinned?: (draftId: string) => void
}) {
  const [busyId, setBusyId] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const pinTarget = async (target: EnrolledPgTargetSummary) => {
    setBusyId(target.target_id)
    setError(null)
    try {
      const pin: PgTargetPin = {
        targetId: target.target_id,
        targetRevision: target.target_revision,
        environment: target.environment,
        endpointHostPortDb: `${target.endpoint.host.toLowerCase()}:${target.endpoint.port}/${target.endpoint.database}`,
        tlsCaSha256: target.tls_ca_sha256,
        readCredentialId: target.principals.read_credential_id,
        readDbUser: target.principals.read_db_user,
        execCredentialId: target.principals.exec_credential_id,
        execDbUser: target.principals.exec_db_user,
        contractSha256: target.contract_sha256,
        operations: target.operations.map((op) => ({
          operationId: op.operation_id,
          kind: op.kind,
          opSha256: op.op_sha256,
          sqlRevision: op.sql_revision,
          expectedObjectSha256: op.expected_object_sha256,
          mode: op.kind === "mutation" ? "ask" : "allow",
        })),
      }
      const res = await postJson(
        "/api/policy/drafts",
        {
          gate: "pg",
          edits: [{ _tag: "PinTarget", target: pin }],
        },
        DraftCreated,
      )
      onPinned?.(res.draftId)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create policy draft")
    } finally {
      setBusyId(null)
    }
  }

  return (
    <section className="card" aria-label="PostgreSQL targets">
      <h3>PostgreSQL targets</h3>
      {error ? <p className="notice danger" role="alert">{error}</p> : null}
      {targets.length === 0 ? (
        <p className="hint">No PostgreSQL targets enrolled yet.</p>
      ) : (
        <ul className="list">
          {targets.map((t) => (
            <li key={t.target_id} className="item">
              <div className="item-main">
                <p className="item-title">
                  <code translate="no">{t.target_id}</code>
                  {" · rev "}
                  {t.target_revision}
                </p>
                <p className="meta">
                  {t.environment} · {t.endpoint.host}:{t.endpoint.port}/{t.endpoint.database} · {t.operations.length} ops
                </p>
              </div>
              <div className="item-actions">
                <button
                  type="button"
                  disabled={busyId === t.target_id}
                  onClick={() => void pinTarget(t)}
                >
                  {busyId === t.target_id ? "Drafting…" : "Pin in policy"}
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
