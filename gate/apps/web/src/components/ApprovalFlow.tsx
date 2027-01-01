import { useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useCallback, useEffect, useRef, useState } from "react"
import type { DenyChoice } from "./ApprovalDecision"
import { clearAskDraft } from "./ApprovalCommsSheet"
import { ApprovalScreen, readableApproval } from "./ApprovalScreen"
import { Page } from "./Page"
import { LiftStatus, useLift } from "./Lift"
import { ErrorBanner } from "./ui"
import { Ok } from "../lib/api"
import { StopAskingReply } from "../lib/approval-api"
import { approveGroupOnVault, approveOnVault, errorMessage, postJson, RequestFailed, returnMember, vaultHref } from "../lib/client"
import { desktopClassHere } from "../lib/device"
import { cameBackToFinished, consumeFinishedReturn, ensurePopTracking, markFinished, onReturnToFinished } from "../lib/finished-approval"
import { decided, reads } from "../lib/reads"
import { useWaitingEvents } from "../lib/waiting-events"
import { type ApprovalPage, type ApprovalPick, approvalFlow, approvalReads, keepPick, keptPick } from "../ui-flows/approval"
import { readCommittedDecision, useApprovalReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff } from "../ui-flows/opening"

/** The address this document loaded, or `null` when the browser does not say. */
const documentUrl = (): URL | null => {
  try {
    const [entry] = performance.getEntriesByType("navigation")
    return entry === undefined ? null : new URL(entry.name)
  } catch {
    return null
  }
}

/** The mark the service worker puts on an approval it opens from a notification (`public/sw.js`). */
const fromNotification = (url: URL | null): boolean => url?.searchParams.get("from") === "notification"

/** The approvals this document showed, by id: a later open of one starts as every open does. */
const openedHere = new Set<string>()

/**
 * The pick this tab kept for approval `id` when this document loaded the
 * approval's own page, as a reload or the way back from the vault page does;
 * else `null`, so an open from a list or a notification starts with the
 * normal opening choice: "just once", or the grant the gate
 * preselects (approval-options §6.3). A notification can open in this same tab, in
 * an app on the home screen, so its open carries a mark.
 */
const pickOnLoad = (id: string): ApprovalPick | null => {
  const url = documentUrl()
  return !openedHere.has(id) && !fromNotification(url) && [`/approvals/${id}`, `/approvals/${id}/next`].includes(url?.pathname ?? "") ? keptPick(id) : null
}

/**
 * Drops the notification's mark from the address once a read of the approval
 * came back, so a reload of the page keeps the pick as any reload does. A read
 * that needs a sign-in first leaves the mark in the return path, so the page
 * that loads after the sign-in still opens with the normal opening choice.
 */
const dropNotificationMark = () => {
  const url = new URL(window.location.href)
  if (!fromNotification(url)) return
  url.searchParams.delete("from")
  window.history.replaceState(window.history.state, "", url)
}

/**
 * The approval page as the flow of `ui-flows/approval.ts`. Every outcome
 * comes from a read of the approval: after a hand-off to the vault page, the
 * watch reads it when the page comes back into view and every 3 s for 10
 * min; otherwise a read runs whenever the page comes back into view. Its
 * routes key it by `id`, so another approval starts a new flow: at Loading,
 * or at the state the read cache's copy of it leads to. This tab keeps the
 * pick for the approval, so a load of its page opens with it.
 * `moveOn`: the person just decided it elsewhere (`/approvals/<id>/next`).
 */
export function ApprovalFlow({ id, moveOn }: { readonly id: string; readonly moveOn: boolean }) {
  const queries = useQueryClient()
  // An approval the read cache holds shows at once, as read, while it is read again (C238). After a decision
  // elsewhere (`moveOn`) the page waits for the fresh read: what the cache holds is from before it.
  const [start] = useState((): ApprovalPage => {
    const loading: ApprovalPage = { _tag: "Loading", moveOn, kept: pickOnLoad(id) }
    const cached = moveOn ? undefined : queries.getQueryData(reads.approval(id).queryKey)
    return cached === undefined
      ? loading
      : (approvalFlow.next(loading, { _tag: "Read", detail: cached, readable: readableApproval(cached) }) ?? loading)
  })
  const { state: page, send, peek, root } = useUiFlow(approvalFlow, start)
  const [readSeq, setReadSeq] = useState(0)
  const [desktop, setDesktop] = useState(false)
  const [endGrantError, setEndGrantError] = useState<string | null>(null)
  const navigate = useNavigate()
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  useEffect(() => setDesktop(desktopClassHere()), [])

  useEffect(() => {
    openedHere.add(id)
  }, [id])
  const readBack = page._tag !== "Loading" && page._tag !== "Failed"
  useEffect(() => {
    if (readBack) dropNotificationMark()
  }, [readBack])
  const pick = page._tag === "Deciding" ? page.pick : undefined
  useEffect(() => {
    if (pick !== undefined) keepPick(id, pick)
  }, [id, pick])

  // Back or a swipe never lands on an approval the person already decided: replace straight to /approvals with zero flash.
  const [passing, setPassing] = useState(() => cameBackToFinished(id))
  useEffect(() => {
    ensurePopTracking()
    const list = () => void navigate({ to: "/approvals", replace: true })
    if (passing) {
      consumeFinishedReturn(id)
      list()
    }
    return onReturnToFinished(id, () => {
      setPassing(true)
      list()
    })
  }, [id, passing, navigate])

  // After the person's decision the page goes on, as their setting says, and leaves no entry to come back to.
  useEffect(() => {
    if (page._tag !== "MovingOn") return
    markFinished(page.detail.id)
    const search = { after: page.detail.id }
    void (page.to._tag === "Request"
      ? navigate({ to: "/approvals/$id", params: { id: page.to.id }, search, replace: true })
      : navigate({ to: "/approvals", search, replace: true }))
  }, [page, navigate])

  /** The approval, or `undefined` when this browser is signed out, which goes to sign-in with this page to come back to. */
  const fetchDetail = useCallback(async () => {
    try {
      const detail = await queries.fetchQuery(reads.approval(id))
      decided(queries, detail)
      return detail
    } catch (cause) {
      if (cause instanceof RequestFailed && cause.status === 401) return undefined
      throw cause
    }
  }, [id, queries])

  const read = useCallback(async () => {
    const detail = await fetchDetail()
    if (detail !== undefined && send({ _tag: "Read", detail, readable: readableApproval(detail) })) {
      setReadSeq((seq) => seq + 1)
    }
    return detail
  }, [fetchDetail, send])

  const { failed: refreshFailed, refresh, refreshAfterPending } = useApprovalReads(
    approvalReads(page),
    read,
    () => send({ _tag: "WatchEnded" }),
    { deferReturns: page._tag === "Loading" },
  )

  /** A lift's read: the approval again, which says whether its agent or instance is still blocked. */
  const stillBlocked = useCallback(async (target: { readonly _tag: string; readonly instanceId?: string }) => {
    const detail = await refresh()
    if (detail === undefined) return true
    return target.instanceId !== undefined ? detail.instanceBlockedUntil !== null : detail.blockedUntil !== null
  }, [refresh])
  const lift = useLift(stillBlocked)

  const load = useCallback(() => {
    refresh().catch((cause: unknown) => {
      if (peek()._tag === "Loading") send({ _tag: "ReadFailed", message: errorMessage(cause) })
    })
  }, [refresh, send, peek])

  useEffect(() => {
    if (!passing) load()
  }, [load, passing])

  const check = () => {
    refresh().catch(() => undefined)
  }

  // Subscribe `/approvals/$id` (which omits `<Nav />`) to live turn-state and decision updates while pending.
  const isLivePending = page._tag === "Deciding" || page._tag === "PolicyReview"
  useWaitingEvents(() => {
    if (mounted.current) check()
  }, isLivePending && !passing)

  // Clear saved per-request Ask drafts once the approval reaches a terminal state (before the sheet unmounts).
  useEffect(() => {
    if (page._tag === "Decided" || page._tag === "MovingOn" || page._tag === "Unreadable") {
      clearAskDraft(id)
    }
  }, [id, page._tag])

  // Between a tap and the page leaving for the vault page, the screen stays as it was (C218).
  const { opening, handOff } = useHandOff(approvalFlow, peek, send, refresh)

  /** Opens the vault page to sign the policy change; its way back moves on, as after an approval. */
  const leaveToSign = (review: StopAskingReply) =>
    window.location.assign(vaultHref(review.vaultUrl, `policy=${review.draftId}${returnMember(`/approvals/${id}/next`)}`))

  /**
   * Approve as picked (approval-options §6.1): store the grant option, which
   * the vault page preselects, and open it; or save the policy change's
   * draft and open it, after the review here when only the person may make
   * it (§6.6) or a standing deny holds it back (C273).
   */
  const approve = () => {
    if (page._tag !== "Deciding") return
    const { pick, detail } = page
    handOff(async () => {
      if (pick._tag === "StopAsking") {
        const review = await postJson(
          "/api/approvals/stop-asking",
          {
            approvalId: id,
            reach: pick.reach,
            ...(pick.machine === undefined ? {} : { machine: pick.machine }),
            ...(pick.selected === undefined ? {} : { selected: pick.selected }),
          },
          StopAskingReply,
        )
        if (review.highImpact || review.standingDenies.length > 0) {
          send({ _tag: "Review", review })
          return false
        }
        leaveToSign(review)
        return true
      }
      const width = detail.options?.forAWhile?.widths.find((w) => pick._tag === "ForAWhile" && w.key === pick.key)
      const chosen =
        pick._tag === "ForAWhile" && width !== undefined
          ? {
              width: width.key,
              minutes: pick.minutes,
              ...(pick.uses === undefined ? {} : { uses: pick.uses }),
              ...(pick.audience === undefined ? {} : { audience: pick.audience }),
              ...(pick.prefix === undefined ? {} : { prefix: pick.prefix }),
              ...(pick.selected === undefined ? {} : { selected: pick.selected }),
            }
          : null
      await postJson("/api/approvals/choose", { approvalId: id, chosen }, Ok)
      await approveOnVault(id, pick._tag === "ForAWhile" ? pick.uses : undefined)
      return true
    })
  }

  /** Approve the approval group (C487) or generalized batch (`approval.batch`) with one tap on the vault page. */
  const approveGroup = () => {
    if (page._tag !== "Deciding") return
    const { group, batchIds, batchHeterogeneous } = page.detail
    const useBatch =
      batchIds !== undefined && batchIds.length > 1 && (batchHeterogeneous === true || batchIds.length > group.length)
    handOff(async () => {
      if (useBatch) await approveGroupOnVault(batchIds, "batch")
      else await approveGroupOnVault(group)
      return true
    })
  }

  const sign = (review: StopAskingReply) =>
    handOff(async () => {
      leaveToSign(review)
      return true
    })

  /** "End now": the grant this approval created ends; the page reads the approval again. */
  const endGrant = (grantId: string) => {
    setEndGrantError(null)
    postJson("/api/grants/revoke", { grantId }, Ok)
      .then(refreshAfterPending)
      .catch((cause: unknown) => {
        setEndGrantError(errorMessage(cause))
        check()
      })
  }

  /**
   * Denies, then reads the outcome so the flow moves on with the decided detail
   * in cache for `DecidedLine`. Keeping the POST separate from the readback
   * ensures a committed deny never falls back to `DenyFailed` (which lands on
   * `Decided` instead of `MovingOn`) or stalls on a stale pre-deny read.
   */
  const denyBy = (call: () => Promise<unknown>) => {
    const stillDenying = () => mounted.current && peek()._tag === "Denying"
    send({ _tag: "Deny" })
    call().then(
      () => {
        if (!stillDenying()) return
        void readCommittedDecision({
          readInitial: refreshAfterPending,
          readRetry: refresh,
          shouldContinue: stillDenying,
          onExhausted: (cause) => {
            if (!stillDenying()) return
            send({ _tag: "DenyFailed", message: errorMessage(cause) })
            check()
          },
        })
      },
      (cause: unknown) => {
        if (!stillDenying()) return
        send({ _tag: "DenyFailed", message: errorMessage(cause) })
        check()
      },
    )
  }
  const agentId = page._tag === "Loading" || page._tag === "Failed" ? undefined : page.detail.agentId
  const deny = ({ reason, standing }: DenyChoice) =>
    denyBy(() =>
      postJson(
        "/api/approvals/deny",
        { approvalId: id, ...(reason.trim() === "" ? {} : { reason: reason.trim() }), ...(standing ? { standing } : {}) },
        Ok,
      ),
    )
  const liftBlock = () => {
    if (agentId !== undefined) lift.lift({ _tag: "Block", agentId })
  }
  const liftInstanceBlock = (blockedInstanceId: string) => {
    if (agentId !== undefined) lift.lift({ _tag: "Block", agentId, instanceId: blockedInstanceId })
  }

  if (passing) return null

  return (
    <Page tabs={false}>
      <div {...lift.root} className="flow">
        <LiftStatus lift={lift.state} onCheck={lift.check} />
      </div>
      <div {...root} data-read-seq={readSeq} className="flow">
        {refreshFailed && page._tag !== "Loading" && page._tag !== "Failed" && page._tag !== "MovingOn" && (
          <ErrorBanner>Couldn’t refresh this approval. Reload to try again.</ErrorBanner>
        )}
        <ApprovalScreen
          page={page}
          deciding={{
            onApprove: approve,
            onApproveGroup: approveGroup,
            onDeny: deny,
            onLiftBlock: liftBlock,
            onLiftInstanceBlock: liftInstanceBlock,
            onPick: (pick) => send({ _tag: "Pick", pick }),
            onSign: sign,
            onBack: () => send({ _tag: "Back" }),
            onEndGrant: endGrant,
          }}
          onRetry={() => {
            send({ _tag: "Retry" })
            load()
          }}
          desktop={desktop}
          opening={opening || lift.opening}
          endGrantError={endGrantError}
        />
      </div>
    </Page>
  )
}
