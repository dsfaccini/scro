import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

/** Records the synthetic browser run without persisting request headers, URLs or bodies. */
export function observeBrowserFailure(context, approvalRead) {
  const consoleLog = []
  const readTrace = []
  const pages = new Map()
  const reads = new WeakMap()
  let readCount = 0

  const onPage = (page) => {
    const tab = pages.size + 1
    const message = (entry) => consoleLog.push({ tab, level: entry.type(), text: entry.text() })
    const error = (entry) => consoleLog.push({ tab, level: "pageerror", text: entry.message })
    pages.set(page, { tab, message, error })
    page.on("console", message)
    page.on("pageerror", error)
  }
  const record = (fields) => readTrace.push({ at: Date.now(), ...fields })
  const onRequest = (request) => {
    const name = approvalRead(request)
    if (name === undefined) return
    const read = { id: ++readCount, name }
    reads.set(request, read)
    record({ ...read, event: "request" })
  }
  const onResponse = (response) => {
    const read = reads.get(response.request())
    if (read !== undefined) record({ ...read, event: "response", status: response.status() })
  }
  const onFinished = (request) => {
    const read = reads.get(request)
    if (read !== undefined) record({ ...read, event: "finished" })
  }
  const onFailed = (request) => {
    const read = reads.get(request)
    if (read !== undefined) record({ ...read, event: "failed", error: request.failure()?.errorText })
  }
  context.pages().forEach(onPage)
  context.on("page", onPage)
  context.on("request", onRequest)
  context.on("response", onResponse)
  context.on("requestfinished", onFinished)
  context.on("requestfailed", onFailed)

  return {
    record,
    async capture(directory = mkdtempSync(join(tmpdir(), "scro-browser-failure-"))) {
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      const write = (name, data) => writeFileSync(join(directory, name), data, { mode: 0o600 })
      const work = []
      for (const [page, { tab }] of pages) {
        if (page.isClosed()) continue
        work.push(page.screenshot({ timeout: 2500 }).then((shot) => write(`tab-${tab}.png`, shot)))
        work.push(
          page.locator("html").evaluate((root) => {
            const snapshot = root.cloneNode(true)
            if (!(snapshot instanceof HTMLElement)) throw new Error("missing document at failure")
            snapshot.dataset.visibilityState = document.visibilityState
            snapshot.querySelectorAll("script, input[type=hidden]").forEach((element) => element.remove())
            // A clone keeps no typed text: copy an approval's, such as another time.
            const typed = ".ask input[type=text]"
            const copies = snapshot.querySelectorAll(typed)
            root.querySelectorAll(typed).forEach((input, i) => {
              if (input instanceof HTMLInputElement) copies[i]?.setAttribute("value", input.value)
            })
            return snapshot.outerHTML
          }, undefined, { timeout: 2500 }).then((dom) => write(`tab-${tab}.html`, dom)),
        )
      }
      const results = await Promise.allSettled(work)
      write("console.json", JSON.stringify(consoleLog, null, 2))
      write("approval-reads.json", JSON.stringify(readTrace, null, 2))
      const errors = results.flatMap((result) => result.status === "rejected" ? [String(result.reason)] : [])
      if (errors.length > 0) write("capture-errors.json", JSON.stringify(errors, null, 2))
      console.error(`Browser failure artifacts: ${directory}`)
    },
    stop() {
      context.off("page", onPage)
      context.off("request", onRequest)
      context.off("response", onResponse)
      context.off("requestfinished", onFinished)
      context.off("requestfailed", onFailed)
      for (const [page, { message, error }] of pages) {
        page.off("console", message)
        page.off("pageerror", error)
      }
    },
  }
}
