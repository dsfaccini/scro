import { applyPgEdits, PgPolicy, type PgTargetPin } from "@scro/core/pg"
import { useQuery } from "@tanstack/react-query"
import { Result, Schema } from "effect"
import { type ReactNode, useState } from "react"
import { DraftCreated, policyInForceOf } from "../lib/api"
import { errorMessage, getJson, postJson } from "../lib/client"
import { CopyPolicyButton } from "./CopyPolicyButton"
import { Loading } from "./Loader"
import { Button, Card, ErrorBanner, Hint } from "./ui"

const Sha256Hex = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))

const PgTargetListReply = Schema.Struct({
  targets: Schema.Array(
    Schema.Struct({
      target_id: Schema.String,
      target_revision: Schema.Int,
      environment: Schema.String,
      endpoint: Schema.Struct({
        host: Schema.String,
        port: Schema.Int,
        database: Schema.String,
        allow_private_endpoint: Schema.Boolean,
      }),
      tls_ca_sha256: Sha256Hex,
      principals: Schema.Struct({
        read_credential_id: Schema.String,
        read_db_user: Schema.String,
        exec_credential_id: Schema.String,
        exec_db_user: Schema.String,
      }),
      contract_sha256: Sha256Hex,
      operations: Schema.Array(
        Schema.Struct({
          operation_id: Schema.String,
          kind: Schema.Literals(["read", "mutation"]),
          sql_revision: Schema.String,
          expected_object_sha256: Sha256Hex,
          op_sha256: Sha256Hex,
        }),
      ),
    }),
  ),
})

type EnrolledPgTargetSummary = (typeof PgTargetListReply.Type)["targets"][number]

const PgPolicyInForce = policyInForceOf(PgPolicy)

export function PgPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  const policyQuery = useQuery({
    queryKey: ["pg-policy"],
    queryFn: () => getJson("/api/policy?gate=pg", PgPolicyInForce),
  })
  const targetsQuery = useQuery({
    queryKey: ["pg-targets"],
    queryFn: () => getJson("/api/pg/targets", PgTargetListReply),
  })
  const [busyId, setBusyId] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [drafted, setDrafted] = useState<string | null>(null)

  const pinTarget = async (target: EnrolledPgTargetSummary) => {
    const inForce = policyQuery.data
    if (inForce === undefined) return
    setBusyId(target.target_id)
    setError(null)
    setDrafted(null)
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
      const next = applyPgEdits(inForce.policy, [{ _tag: "PinTarget", target: pin }])
      if (Result.isFailure(next)) {
        setError(next.failure.message)
        return
      }
      const res = await postJson(
        "/api/policy/drafts",
        {
          gate: "pg",
          base: inForce.version,
          policy: next.success,
        },
        DraftCreated,
      )
      setDrafted(res.draftId)
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusyId(null)
    }
  }

  const targets = targetsQuery.data?.targets ?? []
  const loadError =
    policyQuery.error !== null
      ? errorMessage(policyQuery.error)
      : targetsQuery.error !== null
        ? errorMessage(targetsQuery.error)
        : null

  return (
    <div className="stack policy-view">
      <div className="policy-bar">
        {gatePick}
        <Hint label="About PostgreSQL policy">
          Pin enrolled targets from the vault. Mutations require one passkey tap per execution and cannot create grants.
        </Hint>
        {policyQuery.data !== undefined && <CopyPolicyButton inForce={policyQuery.data} />}
      </div>
      {(error ?? loadError) !== null && <ErrorBanner>{error ?? loadError}</ErrorBanner>}
      {drafted !== null && <p className="notice">Draft created ({drafted}). Sign it on the vault page.</p>}
      <Card title="PostgreSQL targets">
        {targetsQuery.isPending || policyQuery.isPending ? (
          <Loading />
        ) : targets.length === 0 ? (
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
                  <p className="meta" translate="no">
                    {t.environment} · {t.endpoint.host}:{t.endpoint.port}/{t.endpoint.database} · {t.operations.length} ops
                  </p>
                </div>
                <div className="item-actions">
                  <Button
                    type="button"
                    disabled={busyId === t.target_id}
                    onClick={() => void pinTarget(t)}
                  >
                    {busyId === t.target_id ? "Drafting…" : "Pin in policy"}
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}
