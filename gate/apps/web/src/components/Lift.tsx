import { revealInvisible } from "@scro/core"
import { useCallback } from "react"
import { errorMessage, liftFreeze, openMachine, unlockOnVault } from "../lib/client"
import { useReads, useUiFlow } from "../ui-flows/flow"
import { type LiftPage, type LiftTarget, liftFlow, liftReads, liftStart, sameTarget } from "../ui-flows/lift"
import { useOpening } from "../ui-flows/opening"
import { Banner, Button, ErrorBanner } from "./ui"

/**
 * A page's lifts (docs/design/ui-states.md §4.6): `lift` hands a block or a
 * freeze off to the vault page, and the watch then reads with `stillThere`,
 * the page's own read, which says whether the handed-off one is still in
 * force. `root` marks the element that shows `LiftStatus`. `opening` is true
 * from the tap until the page is back in view, while the page disables its
 * controls and changes nothing else (C218).
 */
export function useLift(stillThere: (target: LiftTarget) => Promise<boolean>) {
  const { state, send, peek, root } = useUiFlow(liftFlow, liftStart)
  const read = useCallback(async () => {
    const before = peek()
    if (before._tag !== "HandedOff") return
    const there = await stillThere(before.target)
    const now = peek()
    if (now._tag === "HandedOff" && sameTarget(now.target, before.target)) send({ _tag: "Read", lifted: !there })
  }, [peek, send, stillThere])
  useReads(liftReads(state), read, () => send({ _tag: "WatchEnded" }))
  const { opening, open } = useOpening()
  const lift = (target: LiftTarget) =>
    open(
      async () => {
        await (target._tag === "Block"
          ? openMachine(target.agentId, target.instanceId)
          : target._tag === "Freeze"
            ? liftFreeze(target.prRepo, target.pr, target.frozenAt)
            : unlockOnVault(window.location.pathname.replace(/(.)\/+$/, "$1")))
        return true
      },
      (at) => {
        send({ _tag: "HandOff", target, at })
        read().catch(() => undefined)
      },
      (cause) => send({ _tag: "HandOffFailed", message: errorMessage(cause) }),
    )
  const check = () => {
    read().catch(() => undefined)
  }
  return { state, root, lift, check, opening }
}

const liftedWords = (target: LiftTarget) => {
  switch (target._tag) {
    case "Block":
      return (
        <>
          <code>{revealInvisible(target.instanceId ?? target.agentId)}</code> is unblocked.
        </>
      )
    case "Freeze":
      return (
        <>
          <code>{revealInvisible(target.branch)}</code> is unfrozen.
        </>
      )
    case "Lock":
      return <>The vault is unlocked.</>
  }
}

const liftVerb: Record<LiftTarget["_tag"], string> = { Block: "Unblock", Freeze: "Unfreeze", Lock: "Unlock" }

/** A lift's state: once handed off, Unblock or Unfreeze on the vault page; once lifted, that it is. */
export function LiftStatus({ lift, onCheck }: { readonly lift: LiftPage; readonly onCheck: () => void }) {
  switch (lift._tag) {
    case "Blocked":
      return lift.error === null ? null : <ErrorBanner>{lift.error}</ErrorBanner>
    case "HandedOff":
      return (
        <Banner tone="info">
          <p role="status">
            {liftVerb[lift.target._tag]} on the vault page, then close it. This page updates itself.{" "}
            <Button variant="ghost" size="sm" onClick={onCheck}>
              Check again
            </Button>
          </p>
        </Banner>
      )
    case "Lifted":
      return (
        <Banner tone="success">
          <p role="status">{liftedWords(lift.target)}</p>
        </Banner>
      )
  }
}
