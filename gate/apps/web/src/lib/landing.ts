import { PolicyInForce } from "./api"
import { getJson } from "./client"
import { subscribedHere } from "./push"

/** Where a sign-in returns to: the path `/login` saved before it handed off. */
export const returnKey = "scro-signin-next"

/**
 * `next` as the page on `origin` to return to after sign-in, its query string
 * kept and its fragment dropped (C234); `null` for anything else: an absolute
 * or protocol-relative URL, a path that resolves to another origin, and the
 * sign-in pages themselves.
 */
export const sameOriginReturn = (next: string | null, origin: string): string | null => {
  if (next === null || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return null
  let url: URL
  try {
    url = new URL(next, origin)
  } catch {
    return null
  }
  if (url.origin !== origin || url.pathname === "/login" || url.pathname === "/signin") return null
  return `${url.pathname}${url.search}`
}

/** Sends the browser to sign in, to come back to this page with its query string (C234). */
export const signInAgain = (): void =>
  window.location.assign(`/login?next=${encodeURIComponent(`${window.location.pathname}${window.location.search}`)}`)

/**
 * Where a browser goes once it is signed in: the return path `/login` saved,
 * else onboarding while no policy version is signed (C134), else the
 * overview. It renews this device's notifications first, which also brings
 * them back after a sign-out. `go` navigates within the app.
 */
export const landAfterSignIn = async (go: (path: "/" | "/onboarding") => Promise<void>): Promise<void> => {
  await subscribedHere().catch(() => false)
  let next: string | null = null
  try {
    next = sessionStorage.getItem(returnKey)
    sessionStorage.removeItem(returnKey)
  } catch {
    next = null
  }
  const back = sameOriginReturn(next, window.location.origin)
  if (back !== null) return window.location.assign(back)
  const policy = await getJson("/api/policy", PolicyInForce).catch(() => null)
  await go(policy !== null && policy.version === null ? "/onboarding" : "/")
}
