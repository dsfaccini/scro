import { getGlobalStartContext } from "@tanstack/react-start"
import { useSyncExternalStore } from "react"

/**
 * The person's text size on this device (C506), a pick on the Settings page.
 * A cookie keeps it, so the server renders the page at that size and nothing
 * moves once the page loads; every size in rem follows it
 * (`html[data-text-size]` in styles.css).
 */
export const textSizes = ["small", "default", "large", "larger"] as const
export type TextSize = (typeof textSizes)[number]

const cookieName = "scro-text-size"

/** The text size a `Cookie` header or `document.cookie` names; `default` when it names none. */
export const textSizeOf = (cookies: string | null): TextSize => {
  const value = (cookies ?? "")
    .split(";")
    .map((pair) => pair.trim())
    .find((pair) => pair.startsWith(`${cookieName}=`))
    ?.slice(cookieName.length + 1)
  return textSizes.find((size) => size === value) ?? "default"
}

const listeners = new Set<() => void>()

/** The size the server rendered: on the server the request's, in the browser the one on `<html>`, which a demo build's shell never sets. */
const rendered = (): TextSize =>
  typeof document === "undefined"
    ? (getGlobalStartContext()?.textSize ?? "default")
    : (textSizes.find((size) => size === document.documentElement.dataset["textSize"]) ?? "default")

const picked = (): TextSize => (typeof document === "undefined" ? rendered() : textSizeOf(document.cookie))

/** The text size this page renders at; it changes when the person picks another. */
export const useTextSize = (): TextSize =>
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    picked,
    rendered,
  )

/** Keeps `size` on this device for a year, and renders the open page at it. */
export const setTextSize = (size: TextSize) => {
  const secure = location.protocol === "https:" ? "; Secure" : ""
  document.cookie = `${cookieName}=${size}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`
  for (const listener of listeners) listener()
}
