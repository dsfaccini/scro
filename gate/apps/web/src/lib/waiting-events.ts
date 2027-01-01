import { Schema } from "effect"
import { useEffect, useRef } from "react"
import { getJson } from "./client"

const WaitingEventReply = Schema.Struct({
  seq: Schema.Number,
  changed: Schema.Boolean,
})

const pollIntervalMs = 1_500
const errorBackoffMs = 5_000

/**
 * R21-compatible authenticated change-feed subscriber for `/api/waiting/events`.
 * Issues short finite `wait=0` JSON polls while the tab is visible (leaving
 * generous idle windows for browsers and `networkidle`, enforcing R21 proofs
 * and revocation checks on every tick, and updating active views without reload).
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

    const schedule = (delayMs: number) => {
      if (stopped || controller.signal.aborted) return
      timer = setTimeout(() => {
        void tick()
      }, delayMs)
    }

    const tick = async () => {
      if (stopped || controller.signal.aborted) return
      if (document.visibilityState === "hidden") {
        schedule(pollIntervalMs)
        return
      }
      try {
        const query = seq === null ? "/api/waiting/events?wait=0" : `/api/waiting/events?since=${seq}&wait=0`
        const reply = await getJson(query, WaitingEventReply, controller.signal)
        if (stopped || controller.signal.aborted) return
        const firstRead = seq === null
        seq = reply.seq
        if (!firstRead && reply.changed) {
          cbRef.current()
        }
        schedule(pollIntervalMs)
      } catch {
        if (stopped || controller.signal.aborted) return
        schedule(errorBackoffMs)
      }
    }

    void tick()
    return () => {
      stopped = true
      if (timer !== undefined) clearTimeout(timer)
      controller.abort()
    }
  }, [enabled])
}
