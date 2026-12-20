/**
 * The demo build's client entry: installs the shim, then starts the app as
 * TanStack Start's default client entry does. SPA mode prerenders the shell
 * with the first route still pending, and the client renders that route at
 * once, so React reports the shell's hydration mismatch and renders the tree
 * on the client; the demo drops that one recoverable error.
 */
import "./shim"
import { StrictMode, startTransition } from "react"
import { hydrateRoot } from "react-dom/client"
import { StartClient } from "@tanstack/react-start/client"

const shellMismatch = (error: unknown) =>
  error instanceof Error && (error.message.includes("#418") || error.message.startsWith("Hydration failed"))

startTransition(() => {
  hydrateRoot(
    document,
    <StrictMode>
      <StartClient />
    </StrictMode>,
    {
      onRecoverableError: (error) => {
        if (!shellMismatch(error)) console.error(error)
      },
    },
  )
})
