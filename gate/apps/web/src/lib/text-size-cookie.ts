/**
 * The person's text size on this device (C506), a pick on the Settings page.
 * A cookie keeps it, so the server renders the page at that size and nothing
 * moves once the page loads; every size in rem follows it
 * (`html[data-text-size]` in styles.css).
 */
export const textSizes = ["small", "default", "large", "larger"] as const
export type TextSize = (typeof textSizes)[number]

export const textSizeCookie = "scro-text-size"

/** The text size a `Cookie` header or `document.cookie` names; `default` when it names none. */
export const textSizeOf = (cookies: string | null): TextSize => {
  const value = (cookies ?? "")
    .split(";")
    .map((pair) => pair.trim())
    .find((pair) => pair.startsWith(`${textSizeCookie}=`))
    ?.slice(textSizeCookie.length + 1)
  return textSizes.find((size) => size === value) ?? "default"
}
