import { createFileRoute } from "@tanstack/react-router"
import { useEffect, useState } from "react"
import { Page } from "../components/Page"
import { Loading } from "../components/Loader"
import { Card, ErrorBanner } from "../components/ui"
import { errorMessage, startBoundSignIn, vaultHref } from "../lib/client"
import { parseUiBindFragment } from "../lib/device-proof"

export const Route = createFileRoute("/signin_/bind")({
  head: () => ({ meta: [{ title: "Binding browser · scro" }] }),
  component: SignInBind,
})

/**
 * Vault-rooted first browser `K_ui` binding entry point (§5.1 Step 1).
 * Reads `#bind=<ui_bind_nonce>&device=<device_id>` from the fragment, strips
 * the fragment immediately via `history.replaceState`, signs `POST /api/signin/start`
 * with `K_ui` (`ES384`, binding `ui_bind_nonce_hash`), and hands off to the
 * vault page to complete the binding.
 */
function SignInBind() {
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const parsed = parseUiBindFragment(window.location.hash)
    window.history.replaceState(null, "", window.location.pathname)
    if (parsed === null) {
      setError("This binding link is missing its one-use nonce. Open the vault page to start again.")
      return
    }
    void (async () => {
      try {
        const started = await startBoundSignIn(null, parsed.uiBindNonce)
        window.location.assign(vaultHref(started.vaultUrl, started.fragment))
      } catch (cause) {
        setError(errorMessage(cause))
      }
    })()
  }, [])

  return (
    <Page nav={false}>
      <Card className="auth">
        <div className="stack">
          <h1>Connecting this browser</h1>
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
