import { CredentialOwner, defaultPolicy, Owner, type Policy } from "@scro/core/github"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router"
import { Option, Schema } from "effect"
import { useCallback, useEffect, useState } from "react"
import { Adoption, type CheckState, CredentialRows, prefilledId } from "../components/Onboarding"
import { Page } from "../components/Page"
import { PolicyView } from "../components/PolicyView"
import { ReviewAndSign } from "../components/ReviewAndSign"
import { Loading } from "../components/Loader"
import { Banner, Button, ErrorBanner, Field, Hint, Step } from "../components/ui"
import { VaultLockBanner } from "../components/VaultLock"
import { CredentialCheck, type KnownCredentials, PolicyReview } from "../lib/api"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { reads } from "../lib/reads"
import { useUnsavedGuard } from "../lib/unsaved"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff } from "../ui-flows/opening"
import { policySignFlow, policySignReads, signedPast } from "../ui-flows/policy-sign"

export const Route = createFileRoute("/onboarding")({
  head: () => ({ meta: [{ title: "Set up the policy · scro" }] }),
  component: Onboarding,
})

const isOwner = Schema.is(Owner)

/** Owners from free text: commas or spaces between, `@` and case ignored. */
const parseOwners = (text: string) => {
  const names = [...new Set(text.split(/[\s,]+/).map((s) => s.replace(/^@/, "").toLowerCase()))].filter((s) => s !== "")
  return { owners: names.filter(isOwner), invalid: names.filter((name) => !isOwner(name)) }
}

const isCredentialOwner = Schema.is(CredentialOwner)
/** Whether an entry is not a valid credential id and owner; a predicate would narrow the entry to `never`. */
const badEntry = (entry: { readonly credential: string; readonly owner: string }) =>
  Option.isNone(Schema.decodeUnknownOption(CredentialOwner)(entry))

/** The first version's review; the draft is the form itself. */
interface FirstReview {
  readonly review: PolicyReview
}
const onboardingFlow = policySignFlow<null, FirstReview>("policy-sign")
const emptyKnown: KnownCredentials = { known: [], labels: {} }

function Onboarding() {
  const navigate = useNavigate()
  const queries = useQueryClient()
  const policyRead = useQuery(reads.policy)
  const credentialsRead = useQuery(reads.credentials)
  const inForce = policyRead.data ?? null
  const known = credentialsRead.data ?? emptyKnown
  const [ownersText, setOwnersText] = useState("")
  const [ownersTouched, setOwnersTouched] = useState(false)
  /** Credential ids the person typed, by owner; an owner not here gets `prefilledId`'s. */
  const [typedIds, setTypedIds] = useState<Readonly<Record<string, string>>>({})
  const [oneToken, setOneToken] = useState(false)
  const [checks, setChecks] = useState<Readonly<Record<string, CheckState>>>({})
  const [checkErrors, setCheckErrors] = useState<Readonly<Record<string, string>>>({})
  /** The read credential the person picked; `null` until they pick, which keeps the first credential. */
  const [readCredential, setReadCredential] = useState<string | null>(null)
  const [understood, setUnderstood] = useState(false)
  // The form is the draft: Editing, then Reviewing the first version, then the hand-off (docs/design/ui-states.md §4.5).
  const { state: step, send, peek, root } = useUiFlow(onboardingFlow, { _tag: "Editing", draft: null })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  /** After the hand-off: the policy again, signed once version 1 is in force. */
  const readSigned = useCallback(async () => {
    if (peek()._tag !== "HandedOff") return
    const loaded = await queries.fetchQuery(reads.policy)
    if (peek()._tag === "HandedOff") send({ _tag: "Read", signed: signedPast(null, loaded.version) })
  }, [queries, peek, send])
  useReads(policySignReads(step), readSigned, () => send({ _tag: "WatchEnded" }))
  useReads(onReturn, async () => {
    if (peek()._tag !== "HandedOff") await credentialsRead.refetch()
  })
  // Between the tap and the page leaving for the vault page, the screen stays as it was (C218).
  const { opening, handOff } = useHandOff(onboardingFlow, peek, send, readSigned)
  // Signed: onboarding is done, so the page goes on to the overview.
  useEffect(() => {
    if (step._tag === "Signed") navigate({ to: "/" }).catch(() => undefined)
  }, [step._tag, navigate])

  const dirty =
    step._tag === "Editing" &&
    inForce !== null &&
    inForce.version === null &&
    (ownersText.trim() !== "" || Object.keys(typedIds).length > 0 || understood)
  useUnsavedGuard(dirty)

  const { owners, invalid } = parseOwners(ownersText)
  const idFor = (owner: string) => (typedIds[owner] ?? prefilledId(owner, owners, known.known)).trim().toLowerCase()
  const entries = oneToken && owners.length === 1 ? [] : owners.map((owner) => ({ credential: idFor(owner), owner }))
  const credentials = entries.filter(isCredentialOwner)
  const missingIds = entries.some((entry) => entry.credential === "")
  const badIds = entries.filter((entry) => entry.credential !== "" && badEntry(entry)).map((entry) => entry.credential)
  const twice = new Set(credentials.map((c) => c.credential)).size !== credentials.length
  const read =
    readCredential === null
      ? (credentials[0]?.credential ?? "")
      : credentials.some((c) => c.credential === readCredential)
        ? readCredential
        : ""
  const policy: Policy = {
    ...defaultPolicy(owners),
    ...(credentials.length === 0 ? {} : { credentials }),
    ...(read === "" ? {} : { readCredential: read }),
  }

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  const check = (credential: string, owner: string) => {
    setCheckErrors((cur) => Object.fromEntries(Object.entries(cur).filter(([k]) => k !== owner)))
    setChecks((current) => ({ ...current, [credential]: "checking" }))
    postJson("/api/credentials/check", { credential }, CredentialCheck).then(
      (result) => setChecks((current) => ({ ...current, [credential]: result })),
      (cause: unknown) => {
        setChecks((current) => Object.fromEntries(Object.entries(current).filter(([id]) => id !== credential)))
        setCheckErrors((cur) => ({ ...cur, [owner]: errorMessage(cause) }))
      },
    )
  }

  const loadError = inForce === null && policyRead.error !== null ? errorMessage(policyRead.error) : null
  if (inForce === null) {
    return (
      <Page tabs={false} title="Set up the policy">{error ?? loadError ? <ErrorBanner>{error ?? loadError}</ErrorBanner> : <Loading page />}</Page>
    )
  }

  if (inForce.version !== null) {
    return (
      <Page tabs={false} title="Set up the policy">
        <Banner tone="success" title={`Version ${inForce.version} of the policy is signed.`}>
          <p>
            Change it on the <Link to="/policy">policy page</Link>.
          </p>
        </Banner>
      </Page>
    )
  }

  const changed = () => {
    if (step._tag === "Reviewing") send({ _tag: "BackToDraft", draft: null })
  }
  const ownersDone = owners.length > 0 && invalid.length === 0
  const tokensDone = owners.length > 0 && !missingIds && badIds.length === 0 && !twice
  const ready = ownersDone && tokensDone && understood
  const ownersError =
    ownersTouched && invalid.length > 0
      ? `Not a GitHub login: ${invalid.join(", ")}. Use only letters, digits, hyphens, underscores and dots.`
      : undefined

  const reviewFirst = () => {
    setOwnersTouched(true)
    return run(async () => send({ _tag: "Review", review: { review: await postJson("/api/policy/review", { base: null, policy }, PolicyReview) } }))
  }

  const sign = () =>
    handOff(async () => {
      await signOnVault("/api/policy/drafts", { base: null, policy })
      return true
    })
  const reviewing = step._tag === "Reviewing" || step._tag === "HandedOff" ? step : null

  return (
    <Page
      tabs={false}
      title="Set up the policy"
      lede={
        <>
          Four steps; the last is one passkey signature.
          <Hint label="What scro does until you sign">
            Until you sign the first policy version, scro knows no owners and no tokens: every write an agent makes asks
            you, and while the proxy process offers several tokens, every request is denied, reads too, since scro
            cannot pick one.
          </Hint>
        </>
      }
    >
      <div {...root} className="stack">
        <VaultLockBanner onUnlocked={() => void credentialsRead.refetch()} />
        <Step number={1} title="Your owners" done={ownersDone}>
          <p>
            List the GitHub users and orgs whose repos agents work on.
            <Hint label="What listing an owner does">
              Writes that are allowed by default — pull requests, comments, issues, feature-branch pushes — are allowed
              on their repos. On any other owner's repo scro denies them, since none of your tokens covers that owner,
              so an agent cannot post your code to someone else's repo.
            </Hint>
          </p>
          <Field label="GitHub users or orgs" hint="Separate them with commas or spaces." error={ownersError}>
            {(control) => (
              <input
                {...control}
                value={ownersText}
                onChange={(event) => {
                  setOwnersText(event.target.value)
                  changed()
                }}
                onBlur={() => setOwnersTouched(true)}
                placeholder="e.g. octocat, my-org"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="done"
              />
            )}
          </Field>
        </Step>

        <Step number={2} title="The GitHub tokens in the vault" done={tokensDone}>
          <p>
            Pick the credential id of each owner's token, as the vault page lists it under Credentials, beside the label you
            gave it.
            <Hint label="How scro uses the tokens">
              The vault holds one fine-grained token per owner, each under the credential id the vault page gave it, all in
              the GitHub gate's credential group. scro sends each request with the token of the owner whose repos it acts
              on. While the vault is unlocked, scro lists the GitHub tokens it holds; with one owner and one token, it
              fills that token in.
            </Hint>
          </p>
          {owners.length === 0 ? (
            <p className="muted">List your owners in step 1 first.</p>
          ) : (
            <CredentialRows
              owners={owners}
              idFor={idFor}
              known={known.known}
              labels={known.labels}
              checks={checks}
              checkErrors={checkErrors}
              oneToken={oneToken}
              twice={twice}
              onId={(owner, id) => {
                setTypedIds({ ...typedIds, [owner]: id })
                setCheckErrors((cur) => Object.fromEntries(Object.entries(cur).filter(([k]) => k !== owner)))
                changed()
              }}
              onOneToken={(one) => {
                setOneToken(one)
                changed()
              }}
              onCheck={check}
            />
          )}
          {credentials.length > 0 && (
            <Field
              label="Read credential"
              hint={
                <>
                  For reads that name no owner. With None, many gh commands fail.
                  <Hint label="Which reads name no owner">
                    Before many commands gh asks GitHub who you are and which features it has. Those reads name no
                    owner, so scro cannot pick a token by owner, and with None it denies them.
                  </Hint>
                </>
              }
            >
              {(control) => (
                <select
                  {...control}
                  value={read}
                  onChange={(event) => {
                    setReadCredential(event.target.value)
                    changed()
                  }}
                >
                  <option value="">None</option>
                  {credentials.map((c) => (
                    <option key={c.credential} value={c.credential}>
                      {c.credential} ({c.owner})
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}
          <details className="fold">
            <summary>How to make each token</summary>
            <ul>
              <li>Resource owner: that owner. A fine-grained token covers one owner.</li>
              <li>Repository access: only the repos agents work on, or all of that owner's repos.</li>
              <li>Permissions: Contents, Pull requests and Issues, read and write. Metadata read is always on.</li>
              <li>
                <strong>Leave the Workflows permission off.</strong> GitHub then rejects any push that adds or changes a
                file in <code translate="no">.github/workflows/</code>, so an agent cannot write a workflow that runs with your secrets.
              </li>
              <li>
                Do not vault a classic token: its <code translate="no">repo</code> scope reaches every repo you can access, and with the{" "}
                <code translate="no">workflow</code> scope it can change workflows.
                <Hint label="When you need a classic token">
                  ghcr.io and GitHub Packages take only a classic token with <code translate="no">read:packages</code>, and scro cannot
                  serve them yet. Keep that token outside scro, for <code translate="no">docker login</code>, and keep the vaulted
                  tokens fine-grained.
                </Hint>
              </li>
            </ul>
          </details>
        </Step>

        <Step number={3} title="What scro cannot see" done={understood}>
          <Banner tone="warning" title="A push can run code in CI.">
            <p>
              A push to a feature branch is allowed by default, and a push can run code in CI: a workflow triggered by
              the push, or a script an existing CI step runs, such as a test command in <code translate="no">package.json</code>. That
              code runs with the repo's Actions secrets and its <code translate="no">GITHUB_TOKEN</code>. scro sees the push, not
              what CI does with it.
            </p>
          </Banner>
          <p>This risk is accepted, so limit what CI can do:</p>
          <ul>
            <li>
              Set the default <code translate="no">GITHUB_TOKEN</code> permissions to read in each repo or org (Settings → Actions →
              General → Workflow permissions).
            </li>
            <li>Keep deploy secrets in environments that need a reviewer.</li>
          </ul>
          <label className="check">
            <input type="checkbox" checked={understood} onChange={(event) => setUnderstood(event.target.checked)} />
            <span>I read what scro cannot see and how to scope the tokens.</span>
          </label>
        </Step>

        <Step number={4} title="The defaults you're adopting">
          {error && <ErrorBanner>{error}</ErrorBanner>}
          {reviewing === null ? (
            <>
              <p className="muted">
                {!ownersDone
                  ? "List your owners in step 1 first."
                  : !tokensDone
                    ? "Give each owner's credential id in step 2 first."
                    : understood
                      ? "See what you adopt before you sign."
                      : "Tick the box in step 3 first."}
              </p>
              <Button variant="primary" disabled={busy || !ready} onClick={reviewFirst}>
                Review the first version
              </Button>
            </>
          ) : (
            <>
              <Adoption policy={policy} />
              <details className="fold">
                <summary>Every action and rule</summary>
                <div className="stack">
                  <PolicyView policy={policy} />
                </div>
              </details>
              <h3>Beyond the defaults</h3>
              <ReviewAndSign
                review={reviewing.review.review}
                busy={busy || !understood}
                opening={opening}
                signLabel="Sign on the vault page"
                onSign={sign}
                empty="Nothing: this version is the defaults for your owners, with the tokens above."
                handedOff={reviewing._tag === "HandedOff"}
                onCheck={() => {
                  readSigned().catch(() => undefined)
                }}
                error={reviewing._tag === "Reviewing" ? reviewing.error : null}
              />
            </>
          )}
        </Step>
      </div>
    </Page>
  )
}
