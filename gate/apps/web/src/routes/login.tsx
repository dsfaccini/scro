import { createFileRoute, useNavigate } from "@tanstack/react-router"
import { useCallback, useEffect, useState } from "react"
import { Page } from "../components/Page"
import { Banner, Button, Card, ErrorBanner, Hint } from "../components/ui"
import { useSessionWatch } from "../components/VaultLock"
import { SessionStatus } from "../lib/api"
import { errorMessage, getJson, startBoundSignIn, vaultHref } from "../lib/client"
import { landAfterSignIn, returnKey, sameOriginReturn } from "../lib/landing"
import { vaultLock } from "../lib/vault-lock"

export const Route = createFileRoute("/login")({
  head: () => ({ meta: [{ title: "Sign in · scro" }] }),
  component: Login,
})

const signedIn = (status: SessionStatus) => status.signedIn

/**
 * The page to return to after signing in, with its query string: the page
 * that sent the person here, such as an approval a notification opened or an
 * Always allow link for a bot command (C234). Only a path on this origin.
 */
const returnPath = (): string | null =>
  sameOriginReturn(new URLSearchParams(window.location.search).get("next"), window.location.origin)

/**
 * Sign-in hands off to the vault page (C18): this origin never calls
 * WebAuthn. In R21 enforced mode, `startBoundSignIn` attaches a non-extractable
 * ES384 `K_ui` proof (`signin_start_v1`) and saves the tab-isolated ceremony
 * binding in `sessionStorage` so `/signin` can complete the one-use exchange.
 * Pending signed-out markup never exposes raw approval IDs or request details.
 */
function Login() {
  const navigate = useNavigate()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [fromApproval, setFromApproval] = useState(false)
  const [status, setStatus] = useState<SessionStatus | null>(null)
  /** The server renders the button before its click handler loads; until then a tap does nothing, so it stays disabled. */
  const [hydrated, setHydrated] = useState(false)

  const seen = useCallback(
    (next: SessionStatus) => {
      setStatus(next)
      setBusy(false)
      if (next.signedIn) landAfterSignIn((to) => navigate({ to })).catch((cause: unknown) => setError(errorMessage(cause)))
    },
    [navigate],
  )
  const lockedSinceStart = status !== null && vaultLock(status) === "lockedSinceStart"
  const { watch, stop } = useSessionWatch(seen, signedIn, lockedSinceStart)

  useEffect(() => {
    setFromApproval(returnPath()?.startsWith("/approvals") ?? false)
    setHydrated(true)
    getJson("/api/session", SessionStatus).then(setStatus, () => undefined)
  }, [])

  const signIn = async () => {
    setBusy(true)
    setError(null)
    try {
      const started = await startBoundSignIn(status?.vaultUrl ?? null)
      try {
        const next = returnPath()
        if (next === null) sessionStorage.removeItem(returnKey)
        else sessionStorage.setItem(returnKey, next)
      } catch {
        // Without storage the person lands on the overview instead.
      }
      watch()
      window.location.assign(vaultHref(started.vaultUrl, started.fragment))
    } catch (cause) {
      stop()
      setError(errorMessage(cause))
      setBusy(false)
    }
  }

  return (
    <Page nav={false}>
      <Card className="auth">
        <div className="stack">
          <h1>Sign in to scro</h1>
          {lockedSinceStart ? (
            <Banner tone="warning" title="The vault is locked.">
              <p>The proxy process restarted. The vault page unlocks it, then signs you in: two passkey taps.</p>
            </Banner>
          ) : (
            fromApproval && <p className="muted">You’ll return to this request after signing in.</p>
          )}
          {error && <ErrorBanner>{error}</ErrorBanner>}
          <Button variant="primary" size="lg" block onClick={signIn} disabled={busy || !hydrated} aria-busy={busy || undefined}>
            {lockedSinceStart ? "Unlock and sign in on the vault page" : "Sign in on the vault page"}
          </Button>
          <p className="muted small">
            Lost every passkey?
            <Hint label="Lost every passkey">The vault has no recovery: set scro up again on the vault page.</Hint>
          </p>
        </div>
      </Card>
    </Page>
  )
}
