import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useCallback, useEffect, useRef, useState } from "react"
import type { SessionStatus } from "../lib/api"
import { errorMessage, prefetchVaultUrl, unlockOnVault } from "../lib/client"
import { reads } from "../lib/reads"
import { type VaultLock, vaultLock } from "../lib/vault-lock"
import { onReturn, useReads, watchSince } from "../ui-flows/flow"
import { Banner, Button, ErrorBanner } from "./ui"

/**
 * Reads `GET /api/session` again whenever this page comes back into view, on
 * focus too while `active`, and every 3 s while the page is visible from
 * `watch()` until a read satisfies `done`, for 10 min at most; `stop()` ends
 * that early. It is the generic watch of the UI flows (`useReads`) over the
 * session. An iPhone's home-screen app opens the vault page in a sheet
 * over this page, which stays as it was: this is how the page learns, with
 * no tap, that the vault page unlocked or signed in. In a browser tab the
 * vault page sends the person back, and the page loads afresh.
 */
export function useSessionWatch(
  onStatus: (status: SessionStatus) => void,
  done: (status: SessionStatus) => boolean,
  active: boolean,
): { readonly watch: () => void; readonly stop: () => void } {
  const queries = useQueryClient()
  const [since, setSince] = useState<number | null>(null)
  const read = useCallback(
    () =>
      queries.fetchQuery(reads.session).then((status) => {
        if (done(status)) setSince(null)
        onStatus(status)
      }),
    [onStatus, done, queries],
  )
  const stop = useCallback(() => setSince(null), [])
  // A page left open while the vault was open learns of a later lock when it comes back into view.
  useReads(since === null ? onReturn : watchSince(since), read, stop)
  const latest = useRef(read)
  useEffect(() => {
    latest.current = read
  })
  const focusReads = active || since !== null
  useEffect(() => {
    if (!focusReads) return
    const focused = () => {
      if (document.visibilityState === "visible") latest.current().catch(() => undefined)
    }
    window.addEventListener("focus", focused)
    return () => window.removeEventListener("focus", focused)
  }, [focusReads])
  const watch = useCallback(() => setSince(Date.now()), [])
  return { watch, stop }
}

const isOpen = (status: SessionStatus) => vaultLock(status) === "open"

/** What a lock stops, in plain words, for a page whose person is signed in. */
const lockWords: Record<Exclude<VaultLock, "open">, string> = {
  locked: "Agents' requests fail until you unlock it.",
  lockedSinceStart: "The proxy process restarted. Until you unlock it, agents' requests and approvals fail.",
}

/** The locked vault's banner: what the lock stops and the one action that unlocks it on the vault page. */
export function VaultLockNotice({
  lock,
  busy,
  error,
  onUnlock,
}: {
  readonly lock: Exclude<VaultLock, "open">
  readonly busy: boolean
  readonly error: string | null
  readonly onUnlock: () => void
}) {
  return (
    <Banner tone="warning" title="The vault is locked.">
      <p>{lockWords[lock]}</p>
      <p>
        <Button variant="primary" disabled={busy} aria-busy={busy || undefined} onClick={onUnlock}>
          Unlock on the vault page
        </Button>
      </p>
      {error && <ErrorBanner>{error}</ErrorBanner>}
    </Banner>
  )
}

/**
 * Shows `VaultLockNotice` while the vault is locked, from its own read of
 * `GET /api/session`. Its action hands off with `#unlock=` and this page's
 * path as the return path. Once a read sees the vault unlocked, the banner
 * goes and `onUnlocked` reloads what the lock kept from the page.
 */
export function VaultLockBanner({ onUnlocked }: { readonly onUnlocked?: () => void }) {
  const [lock, setLock] = useState<VaultLock>("open")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const shown = useRef<VaultLock>("open")
  const unlocked = useRef(onUnlocked)
  useEffect(() => {
    unlocked.current = onUnlocked
  })
  // A read after the hand-off ends the busy state: on an iPhone the person may close the vault page's sheet unlocked or not.
  const seen = useCallback((status: SessionStatus) => {
    const next = vaultLock(status)
    const before = shown.current
    shown.current = next
    setLock(next)
    setBusy(false)
    if (before !== "open" && next === "open") unlocked.current?.()
  }, [])
  // The vault's state the read cache holds shows at once, and the read runs again in place (C238).
  const { data: session } = useQuery(reads.session)
  useEffect(() => {
    if (session !== undefined) seen(session)
  }, [session, seen])
  useEffect(prefetchVaultUrl, [])
  const { watch, stop } = useSessionWatch(seen, isOpen, lock !== "open")
  if (lock === "open") return null
  const unlock = () => {
    setBusy(true)
    setError(null)
    watch()
    unlockOnVault(window.location.pathname.replace(/(.)\/+$/, "$1")).catch((cause: unknown) => {
      stop()
      setError(errorMessage(cause))
      setBusy(false)
    })
  }
  return <VaultLockNotice lock={lock} busy={busy} error={error} onUnlock={unlock} />
}
