// What kind of device the page runs on, from what the browser reports. A hint
// for the same-address warning only, never a security check.

/**
 * Whether the browser looks like a desktop or laptop one, not a phone or a
 * tablet: no mobile or tablet token in the user agent, and not an iPad, which
 * reports a Mac user agent but has touch points.
 */
export const desktopClass = (userAgent: string, maxTouchPoints: number): boolean =>
  !/Mobi|Android|iPhone|iPad|iPod/i.test(userAgent) && !(/Macintosh/.test(userAgent) && maxTouchPoints > 1)

/**
 * A device's name from the User-Agent its browser sent when it turned
 * notifications on: the browser and the system, `Safari on iPhone`. It tells
 * the person's devices apart; any browser can send any User-Agent.
 */
export const deviceName = (userAgent: string | null): string => {
  if (userAgent === null) return "A device that turned notifications on before scro kept browser names"
  const browser = /Edg(?:e|A|iOS)?\//.test(userAgent)
    ? "Edge"
    : /Firefox\/|FxiOS\//.test(userAgent)
      ? "Firefox"
      : /SamsungBrowser\//.test(userAgent)
        ? "Samsung Internet"
        : /OPR\//.test(userAgent)
          ? "Opera"
          : /Chrome\/|CriOS\//.test(userAgent)
            ? "Chrome"
            : /Safari\//.test(userAgent)
              ? "Safari"
              : "A browser"
  const system = /iPhone/.test(userAgent)
    ? "iPhone"
    : /iPad/.test(userAgent)
      ? "iPad"
      : /Android/.test(userAgent)
        ? "Android"
        : /CrOS/.test(userAgent)
          ? "ChromeOS"
          : /Macintosh|Mac OS X/.test(userAgent)
            ? "macOS"
            : /Windows/.test(userAgent)
              ? "Windows"
              : /Linux/.test(userAgent)
                ? "Linux"
                : "an unknown system"
  return `${browser} on ${system}`
}

/** `desktopClass` for this browser; false where there is no browser. */
export const desktopClassHere = (): boolean =>
  typeof window !== "undefined" && desktopClass(window.navigator.userAgent, window.navigator.maxTouchPoints)
