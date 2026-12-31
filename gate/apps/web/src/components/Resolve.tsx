import { revealInvisible, withArticle } from "@scro/core"
import { useCallback } from "react"
import { errorMessage, handOff } from "../lib/client"
import { useReads, useUiFlow } from "../ui-flows/flow"
import { useOpening } from "../ui-flows/opening"
import { type ResolvePage, type ResolveTarget, resolveFlow, resolveFragment, resolveReads, resolveStart } from "../ui-flows/resolve"
import { Banner, Button, ErrorBanner } from "./ui"

/**
 * The Now page's hand-offs of waiting items to the vault page (C253), as
 * `useLift` does a lift: `resolve` opens the item's place on the vault page,
 * and the watch then reads with `stillWaiting`, the page's own read of the
 * waiting list. `opening` is true from the tap until the page is back in
 * view, while the page disables its controls and changes nothing else (C218).
 */
export function useResolve(stillWaiting: (id: string) => Promise<boolean>) {
  const { state, send, peek, root } = useUiFlow(resolveFlow, resolveStart)
  const read = useCallback(async () => {
    const before = peek()
    if (before._tag !== "HandedOff") return
    const waiting = await stillWaiting(before.target.id)
    const now = peek()
    if (now._tag === "HandedOff" && now.target.id === before.target.id) send({ _tag: "Read", resolved: !waiting })
  }, [peek, send, stillWaiting])
  useReads(resolveReads(state), read, () => send({ _tag: "WatchEnded" }))
  const { opening, open } = useOpening()
  const resolve = (target: ResolveTarget) =>
    open(
      async () => {
        await handOff(resolveFragment(target))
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
  return { state, root, resolve, check, opening }
}

const agent = (agentId: string | null) => <code>{revealInvisible(agentId ?? "")}</code>

/** What the person does on the vault page for a target of each kind. */
const kindWords: Record<ResolveTarget["kind"], string> = {
  offer: "Store the key",
  request: "Add the key",
  passkey_offer: "Add the passkey",
  machine_offer: "Enroll the machine",
  token: "Renew the token",
  locked: "Unlock the vault",
  window: "Extend the window",
  bundle_template: "Sign the bundle template",
  bundle_activate: "Activate the bundle",
  bundle_remove: "Remove the bundle template",
}

/** What the person does on the vault page for `target`. */
const doWords = (target: ResolveTarget): string => {
  if (target.kind !== "request") return kindWords[target.kind]
  if (target.delete === true) return "Decide the deletion"
  if (target.change !== undefined) return target.change.add === 0 ? "Decide the release" : "Review the change"
  return target.rules === true ? "Review the rules" : target.names ? "Review the names" : kindWords.request
}

/** `target` once the list no longer holds it, whatever ended it. */
const goneWords = (target: ResolveTarget) => {
  switch (target.kind) {
    case "offer":
      return (
        <>
          The {target.batch ? target.title : `${target.title} key`} from {revealInvisible(target.sender)} no longer {target.batch ? "wait" : "waits"}.
        </>
      )
    case "request":
      return (
        <>
          {agent(target.agentId)}'s ask{" "}
          {target.change !== undefined
            ? target.change.add === 0
              ? "to release credentials"
              : "to change its credentials"
            : target.rules === true
              ? `to change rules of its ${target.title} key`
              : target.delete === true
                ? `to delete ${withArticle(target.title)} key`
              : target.names
                ? `for new names of its ${target.title} key`
                : `for ${withArticle(target.title)} key`}{" "}
          no longer waits.
        </>
      )
    case "passkey_offer":
      return <>The passkey offer no longer waits.</>
    case "machine_offer":
      return <>The machine enrollment offer no longer waits.</>
    case "token":
      return target.label === "" ? <>{agent(target.agentId)}'s token no longer waits.</> : <>The token “{target.label}” no longer waits.</>
    case "locked":
      return <>The vault is unlocked.</>
    case "window":
      return <>The vault's window no longer ends within the hour.</>
    case "bundle_template":
      return <>Bundle template <code>{revealInvisible(target.name)}</code> no longer waits.</>
    case "bundle_activate":
      return <>Bundle activation <code>{revealInvisible(target.templateName)}</code> no longer waits.</>
    case "bundle_remove":
      return <>The request to remove bundle template <code>{revealInvisible(target.templateName)}</code> no longer waits.</>
  }
}

/** A hand-off's state: once handed off, what to do on the vault page; once the item is gone, that it is. */
export function ResolveStatus({ resolve, onCheck }: { readonly resolve: ResolvePage; readonly onCheck: () => void }) {
  switch (resolve._tag) {
    case "Waiting":
      return resolve.error === null ? null : <ErrorBanner>{resolve.error}</ErrorBanner>
    case "HandedOff":
      return (
        <Banner tone="info">
          <p role="status">
            {doWords(resolve.target)} on the vault page, then close it. This page updates itself.{" "}
            <Button variant="ghost" size="sm" onClick={onCheck}>
              Check again
            </Button>
          </p>
        </Banner>
      )
    case "Resolved":
      return (
        <Banner tone="success">
          <p role="status">{goneWords(resolve.target)}</p>
        </Banner>
      )
  }
}
