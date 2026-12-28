import { getGlobalStartContext } from "@tanstack/react-start"
import { useSyncExternalStore } from "react"
import { type TextSize, textSizeCookie, textSizeOf, textSizes } from "./text-size-cookie"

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
  document.cookie = `${textSizeCookie}=${size}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`
  for (const listener of listeners) listener()
}
