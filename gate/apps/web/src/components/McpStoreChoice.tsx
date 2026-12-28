import { mcpAllowAllPolicy, McpPolicy } from "@scro/core/mcp"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import { useCallback, useEffect, useRef, useState } from "react"
import { GateReview, policyInForceOf } from "../lib/api"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { gateChangeLines, gateEmptyMessage, gateRuleWarnings } from "../lib/policy-view"
import { reads } from "../lib/reads"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff } from "../ui-flows/opening"
import { policySignFlow, policySignReads, signedPast } from "../ui-flows/policy-sign"
import { ChangesAndSign } from "./ReviewAndSign"
import { Loading } from "./Loader"
import { Banner, Button, Card, ErrorBanner, Fact, FactList, OutcomeBanner } from "./ui"

const InForce = policyInForceOf(McpPolicy)
type InForce = typeof InForce.Type
const mcpPolicyRead = reads.gatePolicy("mcp", InForce)

interface ChoiceReview {
  readonly policy: McpPolicy
  readonly added: number
  readonly review: GateReview
  readonly base: number | null
}

const storeChoiceFlow = policySignFlow<never, ChoiceReview>("policy-sign")

export const mcpStoreChoiceAbout = (
  <>
    <p>
      scro signs a wildcard allow rule for every tool call on this MCP server credential without pinning tool input schemas. Tool calls on
      this server then stop asking.
    </p>
    <p>
      Prefer approving individual tools with Stop asking if the server exposes mutating actions or untrusted third-party tools: Stop asking
      pins each tool's inputSchema hash so schema changes ask again.
    </p>
  </>
)

/**
 * The store choice "Allow all tools on this MCP server" (`2A`): signs a
 * wildcard `allow` policy version for one MCP credential with no schemaSha256
 * pin and an explicit loophole warning.
 */
export function McpStoreChoice({ credentialId }: { readonly credentialId: string }) {
  const queries = useQueryClient()
  const policyRead = useQuery(mcpPolicyRead)
  const inForce = policyRead.data ?? null
  const { state: step, send, peek, root } = useUiFlow(storeChoiceFlow, { _tag: "Viewing" })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const started = useRef(false)

  const loadPolicy = useCallback(() => queries.fetchQuery(mcpPolicyRead), [queries])

  const prepare = useCallback(
    async (current: InForce) => {
      setBusy(true)
      setError(null)
      try {
        const policy = mcpAllowAllPolicy(current.policy, credentialId)
        const review = await postJson("/api/policy/review", { gate: "mcp", base: current.version, policy }, GateReview)
        send({
          _tag: "Review",
          review: { policy, added: policy.rules.length - current.policy.rules.length, review, base: current.version },
        })
      } catch (cause) {
        setError(errorMessage(cause))
      } finally {
        setBusy(false)
      }
    },
    [credentialId, send],
  )

  useEffect(() => {
    if (inForce === null || started.current) return
    started.current = true
    void prepare(inForce)
  }, [inForce, prepare])

  const readSigned = useCallback(async () => {
    const before = peek()
    if (before._tag !== "HandedOff") return
    const loaded = await loadPolicy()
    if (peek() === before) send({ _tag: "Read", signed: signedPast(before.review.base, loaded.version) })
  }, [loadPolicy, peek, send])
  useReads(policySignReads(step), readSigned, () => send({ _tag: "WatchEnded" }))
  useReads(onReturn, async () => {
    if (peek()._tag !== "HandedOff") await policyRead.refetch()
  })
  const { opening, handOff } = useHandOff(storeChoiceFlow, peek, send, readSigned)

  const shownError = error ?? (inForce === null && policyRead.error !== null ? errorMessage(policyRead.error) : null)
  if (inForce === null) {
    return shownError === null ? (
      <Loading />
    ) : (
      <div className="stack">
        <ErrorBanner>{shownError}</ErrorBanner>
        <div className="actions">
          <Button onClick={() => void policyRead.refetch()}>Try again</Button>
        </div>
      </div>
    )
  }

  const reviewing = step._tag === "Reviewing" || step._tag === "HandedOff" ? step : null

  return (
    <div {...root} className="stack">
      <FactList>
        <Fact label="MCP server">
          <code translate="no">{credentialId}</code>
        </Fact>
      </FactList>
      {error && <ErrorBanner>{error}</ErrorBanner>}
      {step._tag === "Signed" && (
        <OutcomeBanner>
          <p role="status">Signed. Agents may call all tools on {credentialId} without asking. MCP policy version {step.version} is in force.</p>
          <p>
            <Link to="/approvals" className="btn btn-primary">
              Back to Now
            </Link>
          </p>
        </OutcomeBanner>
      )}
      {reviewing !== null && reviewing.review.added === 0 && (
        <Banner tone="success">
          <p role="status">
            Agents may already call all tools on <code translate="no">{credentialId}</code> without asking (MCP policy version {inForce.version}).
          </p>
          <p>
            <Link to="/approvals" className="btn btn-primary">
              Back to Now
            </Link>
          </p>
        </Banner>
      )}
      {reviewing !== null &&
        reviewing.review.added > 0 &&
        reviewing.review.review.lines.length === 0 &&
        !reviewing.review.review.tooLarge &&
        reviewing.review.review.emptyReason !== "shadowed" &&
        (reviewing.review.review.shadowWarnings ?? []).length === 0 && (
        <Banner tone="success">
          <p role="status">
            Nothing to sign: every tool call on <code translate="no">{credentialId}</code> gets this answer already.
          </p>
        </Banner>
      )}
      {reviewing !== null &&
        reviewing.review.added > 0 &&
        (reviewing.review.review.lines.length > 0 ||
          reviewing.review.review.tooLarge ||
          reviewing.review.review.emptyReason === "shadowed" ||
          (reviewing.review.review.shadowWarnings ?? []).length > 0) && (
        <Card title={<>On <code translate="no">{credentialId}</code></>}>
          <ChangesAndSign
            lines={gateChangeLines(reviewing.review.review)}
            loosens={reviewing.review.review.loosens}
            ruleWarnings={gateRuleWarnings(reviewing.review.review)}
            shadowWarnings={reviewing.review.review.shadowWarnings ?? []}
            shadowedRules={reviewing.review.review.shadowedRules ?? []}
            empty={gateEmptyMessage("MCP", reviewing.review.base, reviewing.review.review)}
            busy={busy}
            opening={opening}
            signLabel="Sign on the vault page"
            onSign={() =>
              handOff(async () => {
                await signOnVault("/api/policy/drafts", { gate: "mcp", base: reviewing.review.base, policy: reviewing.review.policy, storeChoice: true })
                return true
              })
            }
            handedOff={reviewing._tag === "HandedOff"}
            onCheck={() => {
              readSigned().catch(() => undefined)
            }}
            error={reviewing._tag === "Reviewing" ? reviewing.error : null}
          />
        </Card>
      )}
    </div>
  )
}
