import { revealInvisible } from "@scro/core"
import { CloudflarePolicy, cloudflareActions, cloudflareStoreChoiceDenied, withCloudflareStoreChoice } from "@scro/core/cloudflare"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react"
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

const InForce = policyInForceOf(CloudflarePolicy)
type InForce = typeof InForce.Type
const cloudflarePolicyRead = reads.gatePolicy("cloudflare", InForce)

/** The version the choice signs: the policy in force with the account's rules, and its review. */
interface ChoiceReview {
  readonly account: string
  readonly policy: CloudflarePolicy
  /** How many of the account's rules the policy in force lacks: none once the choice is in force. */
  readonly added: number
  readonly review: GateReview
  readonly base: number | null
}
const storeChoiceFlow = policySignFlow<never, ChoiceReview>("policy-sign")

const reviewFor = async (inForce: InForce, account: string): Promise<ChoiceReview> => {
  const policy = withCloudflareStoreChoice(inForce.policy, account)
  const review = await postJson("/api/policy/review", { gate: "cloudflare", base: inForce.version, policy }, GateReview)
  return { account, policy, added: policy.rules.length - inForce.policy.rules.length, review, base: inForce.version }
}

/** What stays denied, in the action table's words. */
const deniedText = cloudflareStoreChoiceDenied
  .map((name) => {
    const words = cloudflareActions[name].description.split(":")[0] ?? name
    return words.charAt(0).toLowerCase() + words.slice(1)
  })
  .join("; ")

/** The choice's explanation, behind the title's hint. */
export const storeChoiceAbout = (
  <>
    <p>
      scro signs one allow rule per Cloudflare action, on the account you pick. Agents' requests there no longer ask, whatever the action's
      default. The token stays the bound: Cloudflare refuses what it does not allow.
    </p>
    <p>Still denied: {deniedText}.</p>
    <p>
      Still asks: a GraphQL analytics query without a single readable target, and any call outside the account. History, an agent
      block and a later edit of the Cloudflare policy work as before, with no new key.
    </p>
  </>
)

/**
 * The store choice "Let agents do what this token allows" for one Cloudflare
 * key (C365): the account, read with the key itself, then the review of the
 * version that allows each action there, signed on the vault page.
 */
export function CloudflareStoreChoice({ credential }: { readonly credential: string }) {
  const queries = useQueryClient()
  const accountsQuery = useMemo(() => reads.cloudflareAccounts(credential), [credential])
  const accountsRead = useQuery(accountsQuery)
  const policyRead = useQuery(cloudflarePolicyRead)
  const key = accountsRead.data ?? null
  const inForce = policyRead.data ?? null
  const { state: step, send, peek, root } = useUiFlow(storeChoiceFlow, { _tag: "Viewing" })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const autoPicked = useRef(false)
  const pickName = useId()

  const loadPolicy = useCallback(() => queries.fetchQuery(cloudflarePolicyRead), [queries])

  const pick = useCallback(
    async (policy: InForce, account: string) => {
      setBusy(true)
      setError(null)
      try {
        send({ _tag: "Review", review: await reviewFor(policy, account) })
      } catch (cause) {
        setError(errorMessage(cause))
      } finally {
        setBusy(false)
      }
    },
    [send],
  )

  useEffect(() => {
    if (key === null || inForce === null || autoPicked.current) return
    const [only] = key.accounts
    if (key.accounts.length === 1 && only !== undefined) {
      autoPicked.current = true
      void pick(inForce, only.id)
    }
  }, [key, inForce, pick])

  /** After the hand-off: the policy again, signed once a version past the draft's base is in force. */
  const readSigned = useCallback(async () => {
    const before = peek()
    if (before._tag !== "HandedOff") return
    const loaded = await loadPolicy()
    if (peek() === before) send({ _tag: "Read", signed: signedPast(before.review.base, loaded.version) })
  }, [loadPolicy, peek, send])
  useReads(policySignReads(step), readSigned, () => send({ _tag: "WatchEnded" }))
  useReads(onReturn, async () => {
    if (peek()._tag !== "HandedOff") await Promise.all([accountsRead.refetch(), policyRead.refetch()])
  })
  // Between the tap and the page leaving for the vault page, the screen stays as it was (C218).
  const { opening, handOff } = useHandOff(storeChoiceFlow, peek, send, readSigned)

  const readFailed = [accountsRead, policyRead].find((r) => r.data === undefined && r.error !== null)
  const shownError = error ?? (readFailed === undefined ? null : errorMessage(readFailed.error))

  if (key === null || inForce === null) {
    return shownError === null ? (
      <Loading />
    ) : (
      <div className="stack">
        <ErrorBanner>{shownError}</ErrorBanner>
        <div className="actions">
          <Button
            onClick={() => {
              setError(null)
              void Promise.all([accountsRead.refetch(), policyRead.refetch()])
            }}
          >
            Try again
          </Button>
        </div>
      </div>
    )
  }

  const reviewing = step._tag === "Reviewing" || step._tag === "HandedOff" ? step : null
  const picked = reviewing?.review.account
  const accountName = (id: string) => {
    const a = key.accounts.find((x) => x.id === id)
    return (
      <>
        {a === undefined ? "" : `${revealInvisible(a.name)} `}
        <code translate="no">{id}</code>
      </>
    )
  }
  return (
    <div {...root} className="stack">
      <FactList>
        <Fact label="Key">
          <code translate="no">{credential}</code>
          {key.credential.label === "" ? null : ` ${revealInvisible(key.credential.label)}`}
        </Fact>
        {key.accounts.length === 1 && picked !== undefined && <Fact label="Account">{accountName(picked)}</Fact>}
      </FactList>
      {error && <ErrorBanner>{error}</ErrorBanner>}
      {key.accounts.length === 0 && (
        <Banner tone="warning" title="This token reaches no account.">
          <p>Make a token for one account on Cloudflare, store it, and choose again.</p>
        </Banner>
      )}
      {key.accounts.length > 1 && step._tag !== "Signed" && (
        <fieldset className="choices" disabled={busy || step._tag === "HandedOff"}>
          <legend>Account</legend>
          {key.accounts.map((a) => (
            <label key={a.id} className="check choice">
              <input type="radio" name={pickName} checked={picked === a.id} onChange={() => pick(inForce, a.id)} />
              <span>
                {revealInvisible(a.name)} <code translate="no">{a.id}</code>
              </span>
            </label>
          ))}
        </fieldset>
      )}
      {step._tag === "Signed" && (
        <OutcomeBanner>
          <p role="status">Signed. Agents do what this token allows, without asking. Cloudflare policy version {step.version} is in force.</p>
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
            Agents do what this token allows on {accountName(reviewing.review.account)}, without asking: Cloudflare policy version {inForce.version}{" "}
            allows it.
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
          <p role="status">Nothing to sign: every request on {accountName(reviewing.review.account)} gets this answer already.</p>
        </Banner>
      )}
      {reviewing !== null &&
        reviewing.review.added > 0 &&
        (reviewing.review.review.lines.length > 0 ||
          reviewing.review.review.tooLarge ||
          reviewing.review.review.emptyReason === "shadowed" ||
          (reviewing.review.review.shadowWarnings ?? []).length > 0) && (
        <Card title={<>On {accountName(reviewing.review.account)}</>}>
          <ChangesAndSign
            lines={gateChangeLines(reviewing.review.review)}
            loosens={reviewing.review.review.loosens}
            ruleWarnings={gateRuleWarnings(reviewing.review.review)}
            shadowWarnings={reviewing.review.review.shadowWarnings ?? []}
            shadowedRules={reviewing.review.review.shadowedRules ?? []}
            empty={gateEmptyMessage("Cloudflare", reviewing.review.base, reviewing.review.review)}
            busy={busy}
            opening={opening}
            signLabel="Sign on the vault page"
            onSign={() =>
              handOff(async () => {
                await signOnVault("/api/policy/drafts", { gate: "cloudflare", base: reviewing.review.base, policy: reviewing.review.policy, storeChoice: true })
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
