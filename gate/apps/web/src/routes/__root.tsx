import { QueryClientProvider } from "@tanstack/react-query"
import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router"
import { useEffect, useState } from "react"
import { onWaitingPush, sweepNotifications } from "../lib/push"
import { ensurePopTracking } from "../lib/finished-approval"
import { newQueryClient, reads } from "../lib/reads"
import { useTextSize } from "../lib/text-size"
import stylesheet from "../styles.css?url"

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1, viewport-fit=cover" },
      { name: "color-scheme", content: "light dark" },
      { title: "scro" },
    ],
    links: [
      { rel: "stylesheet", href: stylesheet },
      { rel: "icon", href: "/favicon.svg", type: "image/svg+xml" },
      { rel: "apple-touch-icon", href: "/apple-touch-icon.png" },
      { rel: "manifest", href: "/manifest.json" },
    ],
  }),
  component: RootComponent,
})

function RootComponent() {
  // One read cache per page load in the browser, and one per request on the server, which reads nothing.
  const [queries] = useState(newQueryClient)
  useEffect(() => {
    // A page restored from the back-forward cache opens without mounting again.
    const restored = (event: PageTransitionEvent) => {
      if (event.persisted) sweepNotifications()
    }
    sweepNotifications()
    ensurePopTracking()
    document.addEventListener("visibilitychange", sweepNotifications)
    window.addEventListener("pageshow", restored)
    return () => {
      document.removeEventListener("visibilitychange", sweepNotifications)
      window.removeEventListener("pageshow", restored)
    }
  }, [])
  // A push to this device: the waiting list moved, so the open page reads it again (C263).
  useEffect(() => onWaitingPush(() => void queries.invalidateQueries({ queryKey: reads.waiting.queryKey })), [queries])
  const textSize = useTextSize()
  return (
    <html lang="en" data-text-size={textSize === "default" ? undefined : textSize}>
      <head>
        <HeadContent />
        <meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)" />
        <meta name="theme-color" content="#161b22" media="(prefers-color-scheme: dark)" />
      </head>
      <body>
        <div className="top-edge" aria-hidden="true" />
        <QueryClientProvider client={queries}>
          <Outlet />
        </QueryClientProvider>
        <Scripts />
      </body>
    </html>
  )
}
