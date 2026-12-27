import { createFileRoute, useNavigate } from "@tanstack/react-router"
import { useEffect, useState } from "react"
import { Page } from "../components/Page"
import { Loading } from "../components/Loader"
import { Card, ErrorBanner } from "../components/ui"
import { errorMessage, finishBoundSignIn, startBoundSignIn, vaultHref } from "../lib/client"
import { parseSignInReturnFragment, parseUiBindFragment } from "../lib/device-proof"
import { landAfterSignIn } from "../lib/landing"

export const Route = createFileRoute("/signin")({
  head: () => ({ meta: [{ title: "Signing in · scro" }] }),
  component: SignIn,
})

/**
 * Where the vault page sends the person back with `#code=<code>` (or R21
 * `#code=<code>&ceremony=<ceremony_id>`). Strips the fragment before trading
 * the one-use code with the browser's HttpOnly sign-in cookie and `K_ui`
 * `gate.signin_finish` proof, then returns to the exact saved path without
 * side effects.
 */
function SignIn() {
  const navigate = useNavigate()
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const hash = window.location.hash
    window.history.replaceState(null, "", window.location.pathname)

    const bind = parseUiBindFragment(hash)
    if (bind !== null) {
      void (async () => {
        try {
          const started = await startBoundSignIn(null, bind.uiBindNonce)
          window.location.assign(vaultHref(started.vaultUrl, started.fragment))
        } catch (cause) {
          setError(errorMessage(cause))
        }
      })()
      return
    }

    const parsed = parseSignInReturnFragment(hash)
    if (parsed === null) {
      setError("This page needs the code the vault page sends back. Sign in again.")
      return
    }
    void (async () => {
      try {
        await finishBoundSignIn(parsed.ceremonyId, parsed.code)
        await landAfterSignIn((to) => navigate({ to }))
      } catch (cause) {
        setError(errorMessage(cause))
      }
    })()
  }, [navigate])

  return (
    <Page nav={false}>
      <Card className="auth">
        <div className="stack">
          <h1>Signing in</h1>
          {error === null ? <Loading>One moment…</Loading> : <ErrorBanner>{error}</ErrorBanner>}
          {error !== null && (
            <p>
              <a className="btn btn-primary" href="/login">
                Sign in again
              </a>
            </p>
          )}
        </div>
      </Card>
    </Page>
  )
}
