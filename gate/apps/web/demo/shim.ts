/**
 * The docs site demo's shim (`site/demo/`), which `client.tsx` installs
 * before the gate app starts. The app runs in an iframe of the demo page, the
 * host. The shim sends every `/api/` request the app makes to the host's fake
 * backend, and every navigation that leaves the app, the hand-off to the
 * vault page, to the host, which shows the vault page beside it. It keeps
 * the app from asking the browser for notifications.
 */

/** What the demo page offers its frames, as `window.parent.scroDemo`. */
interface DemoHost {
  gateFetch(method: string, path: string, body: string | null): Promise<{ readonly status: number; readonly body: string }>
  leave(frame: Window, url: string): void
}

const isHost = (value: unknown): value is DemoHost =>
  typeof value === "object" &&
  value !== null &&
  "gateFetch" in value &&
  typeof value.gateFetch === "function" &&
  "leave" in value &&
  typeof value.leave === "function"

const host = window.parent === window ? undefined : Reflect.get(window.parent, "scroDemo")
if (!isHost(host)) throw new Error("the demo's gate app runs only in the demo page")

const pageFetch = window.fetch.bind(window)

window.fetch = Object.assign(async (input: RequestInfo | URL, init?: RequestInit) => {
  const request = new Request(input, init)
  const url = new URL(request.url)
  if (url.origin !== window.location.origin || !url.pathname.startsWith("/api/")) return pageFetch(input, init)
  const body = request.method === "GET" || request.method === "HEAD" ? null : await request.text()
  const answer = await host.gateFetch(request.method, `${url.pathname}${url.search}`, body)
  return new Response(answer.body, { status: answer.status, headers: { "content-type": "application/json" } })
}, window.fetch)

// A navigation to another document, such as the hand-off to the vault page,
// goes to the host instead; the app stays as it is, as it does under the
// vault page's sheet on a phone. Without the Navigation API the browser
// navigates, and the host sees the frame load the other page.
const app = import.meta.env.BASE_URL
window.navigation?.addEventListener("navigate", (event) => {
  const to = new URL(event.destination.url)
  if (to.origin === window.location.origin && to.pathname.startsWith(app)) return
  if (!event.cancelable) return
  event.preventDefault()
  host.leave(window, to.href)
})

// The demo records a run for each listed time at the most uses, not for a
// typed time or fewer uses, so the approval page offers neither here: every
// choice it shows plays as picked. A browser that lists a hidden option in its
// own picker still offers "another time…", so picking it changes nothing.
const recordedOnly = new CSSStyleSheet()
recordedOnly.replaceSync(`
  .ask-word option[value="custom"] { display: none; }
  .ask-word:has(select[aria-label="How many times"]) { pointer-events: none; background: none; box-shadow: none; }
  .ask-word:has(select[aria-label="How many times"]) svg { display: none; }
`)
document.adoptedStyleSheets = [...document.adoptedStyleSheets, recordedOnly]
let picked = ""
window.addEventListener("focusin", ({ target }) => { if (target instanceof HTMLSelectElement) picked = target.value }, true)
window.addEventListener("change", (event) => {
  const { target } = event
  if (!(target instanceof HTMLSelectElement)) return
  if (target.value !== "custom") {
    picked = target.value
    return
  }
  event.stopImmediatePropagation()
  target.value = picked
}, true)

// The demo never asks the viewer's browser to allow notifications for the
// docs site: the app's notifications are the demo page's own. Turn on then
// says what it says where the browser blocks them.
if (typeof Notification !== "undefined") Notification.requestPermission = async () => "denied"
