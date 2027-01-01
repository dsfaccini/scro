import { Schema } from "effect"
import { useEffect, useRef } from "react"
import { getJson, RequestFailed, StaleSessionError } from "./client"

const WaitingEventReply = Schema.Struct({
  seq: Schema.Number,
  changed: Schema.Boolean,
})

const initialDelayMs = 750
const retryDelayMs = 5_000

/**
 * R21-compatible authenticated bounded long-poll subscriber for
 * `/api/waiting/events?since=<seq>&wait=25`.
 *
 * - Delays initial long-poll slightly past mount so initial page load reaches
 *   `networkidle` cleanly without blocking tests or first paint.
 * - Immediately stops on `401`/`403`/`409` or `StaleSessionError` (zero
 *   post-logout/revocation spin).
 * - Pauses while hidden and wakes immediately on `visibilitychange`.
 */
export function useWaitingEvents(onChange: () => void, enabled = true) {
  const cbRef = useRef(onChange)
  cbRef.current = onChange

  useEffect(() => {
    if (!enabled || typeof window === "undefined") return
    let stopped = false
    let seq: number | null = null
    let timer: ReturnType<typeof setTimeout> | undefined
    const controller = new AbortController()

    const waitUntil = (ms: number) =>
      new Promise<void>((resolve) => {
        const done = () => {
          controller.signal.removeEventListener("abort", done)
          resolve()
        }
        timer = setTimeout(done, ms)
        controller.signal.addEventListener("abort", done, { once: true })
      })

    const waitVisible = () =>
      new Promise<void>((resolve) => {
        if (document.visibilityState === "visible" || stopped || controller.signal.aborted) {
          resolve()
          return
        }
        const done = () => {
          document.removeEventListener("visibilitychange", onVis)
          controller.signal.removeEventListener("abort", done)
          resolve()
        }
        const onVis = () => {
          if (document.visibilityState === "visible") done()
        }
        document.addEventListener("visibilitychange", onVis)
        controller.signal.addEventListener("abort", done, { once: true })
      })

    const loop = async () => {
      await waitUntil(initialDelayMs)
      while (!stopped && !controller.signal.aborted) {
        if (document.visibilityState === "hidden") {
          await waitVisible()
          continue
        }
        try {
          const query = seq === null ? "/api/waiting/events?wait=0" : `/api/waiting/events?since=${seq}&wait=25`
          const reply = await getJson(query, WaitingEventReply, controller.signal)
          if (stopped || controller.signal.aborted) return
          const firstRead = seq === null
          seq = reply.seq
          if (!firstRead && reply.changed) {
            cbRef.current()
          }
        } catch (cause) {
          if (stopped || controller.signal.aborted) return
          if (
            cause instanceof StaleSessionError ||
            (cause instanceof RequestFailed && (cause.status === 401 || cause.status === 403 || cause.status === 409))
          ) {
            stopped = true
            return
          }
          await waitUntil(retryDelayMs)
        }
      }
    }

    void loop()
    return () => {
      stopped = true
      if (timer !== undefined) clearTimeout(timer)
      controller.abort()
    }
  }, [enabled])
}
