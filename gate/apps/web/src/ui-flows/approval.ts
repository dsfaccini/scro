import { GrantAudience } from "@scro/core"
import { Option, Schema } from "effect"
import {
  type ApprovalDetail,
  type ApprovalOptions,
  type ApprovalSummary,
  StopAskingMachineReach,
  StopAskingReach,
  type StopAskingReply,
} from "../lib/approval-api"
import { noReads, onReturn, type Reads, type Transition, uiFlow, watchSince } from "./flow"

// The approval page, `/approvals/$id` (docs/design/ui-states.md §4.2). The
// page hands the approval off to the vault page and learns the outcome only
// from a read of the approval (R3): on an iPhone home-screen app the vault
// page runs in a sheet over this page, which stays as it was. Back from the
// vault page, the page shows what it showed before the tap, every control
// usable, while the watch reads the approval (C-approval-page-return). A
// link to another approval is a new address, so it starts a new flow: at
// Loading, or at what a read of the approval the read cache holds leads to
// (C238).
//
// The approval question's pick (approval-options §6.1, ui-states.md §4.12)
// rides Deciding and PolicyReview: "just once" on every open, or the
// width the gate preselects (a Cloudflare deploy's, C351); the pick this tab
// kept for the approval when its page loads again, as on the way back from
// the vault page or a reload; and the pick kept when a hand-off comes back
// undecided.
//
// A decision the person makes here, or on the vault page, moves on (C217):
// a read that shows it decided after the hand-off or the deny leads to
// MovingOn, which leaves for the next request or the list, as the person's
// setting says. `/approvals/<id>/next`, where the vault page's Back to scro
// goes, starts at a Loading that moves on the same way.

/** The option of the approval question the person picked, with what they chose under it. */
export type ApprovalPick =
  | { readonly _tag: "Once" }
  /** A grant: the offer's choice `key`, its minutes, optional choosable `uses`, and optional audience. */
  | {
      readonly _tag: "ForAWhile"
      readonly key: string
      readonly minutes: number
      readonly uses?: number | undefined
      readonly audience?: GrantAudience | undefined
      readonly prefix?: string | undefined
      readonly selected?: ReadonlyArray<string> | undefined
    }
  | {
      readonly _tag: "StopAsking"
      readonly reach: StopAskingReach["reach"]
      readonly machine?: StopAskingMachineReach | undefined
      /** The values picked beside the request's own, as on a grant (C-observed-values). */
      readonly selected?: ReadonlyArray<string> | undefined
    }

export const pickOnce: ApprovalPick = { _tag: "Once" }

/** The pick the page opens with: "just once", or the width the gate preselects at the cap. */
export const openingPick = (options: ApprovalOptions | null): ApprovalPick => {
  const preselected = options?.forAWhile?.preselected
  const audience: GrantAudience | undefined = options?.forAWhile?.group !== undefined ? "group" : undefined
  return preselected === undefined || preselected === null
    ? pickOnce
    : {
        _tag: "ForAWhile",
        key: preselected.key,
        minutes: preselected.minutes,
        ...(audience === undefined ? {} : { audience }),
      }
}

/** The longest grant the person may pick, in minutes: the grant cap, which ends the offered durations (`durationsUnder`). */
export const capMinutes = (durations: ReadonlyArray<number>): number => Math.max(0, ...durations)

/** Whether the options still offer every value picked beside the request's own, at the pick's width or reach. */
const selectionHolds = (options: ApprovalOptions | null, at: boolean, selected: ReadonlyArray<string> | undefined): boolean => {
  if (selected === undefined || selected.length === 0) return true
  const selection = options?.selection
  return selection !== undefined && at && selected.length < selection.max && selected.every((value) => selection.values.some((offered) => offered.value === value))
}

/** Whether the options still hold `pick`: a read may bring other options after the policy changed. */
export const pickHolds = (options: ApprovalOptions | null, pick: ApprovalPick): boolean => {
  switch (pick._tag) {
    case "Once":
      return true
    case "ForAWhile": {
      const width = options?.forAWhile?.widths.find((w) => w.key === pick.key)
      if (width === undefined || options?.forAWhile == null) return false
      const maxMinutes = width.cap?.minutes ?? capMinutes(width.durations ?? options.forAWhile.durations)
      const maxUses = width.cap?.uses ?? width.uses ?? options.forAWhile.uses
      const usesOk = pick.uses === undefined || (Number.isInteger(pick.uses) && pick.uses >= 1 && pick.uses <= maxUses)
      return (
        Number.isInteger(pick.minutes) &&
        pick.minutes >= 1 &&
        pick.minutes <= maxMinutes &&
        usesOk &&
        selectionHolds(options, pick.key === options.selection?.width, pick.selected) &&
        (pick.audience !== "group" || options.forAWhile.group !== undefined)
      )
    }
    case "StopAsking": {
      const reach = options?.stopAsking?.reaches.find((r) => r.reach === pick.reach)
      if (reach === undefined || !selectionHolds(options, pick.reach === options?.selection?.reach, pick.selected)) return false
      return pick.machine === undefined || reach.machines === undefined || reach.machines.some((m) => m.reach === pick.machine)
    }
  }
}

/**
 * A pick as this tab keeps it for one approval across a load of the page: the option and its
 * minutes, uses, width or reach. An older page also kept whether the grant let CI, build and dependency files through;
 * such a pick opens as the same grant without them.
 */
const KeptPick = Schema.Union([
  Schema.Struct({ _tag: Schema.Literal("Once") }),
  Schema.Struct({
    _tag: Schema.Literal("ForAWhile"),
    key: Schema.String,
    minutes: Schema.Int,
    uses: Schema.optionalKey(Schema.Int),
    audience: Schema.optionalKey(GrantAudience),
    prefix: Schema.optionalKey(Schema.String),
    selected: Schema.optionalKey(Schema.Array(Schema.String)),
  }),
  Schema.Struct({
    _tag: Schema.Literal("StopAsking"),
    reach: StopAskingReach.fields.reach,
    machine: Schema.optionalKey(StopAskingMachineReach),
    selected: Schema.optionalKey(Schema.Array(Schema.String)),
  }),
])
const decodeKeptPick = Schema.decodeUnknownOption(Schema.fromJsonString(KeptPick))

/** The pick this tab kept for approval `id`; `null` for none, or one it cannot read. The flow checks it against the options. */
export const keptPick = (id: string): ApprovalPick | null => {
  try {
    return Option.getOrNull(decodeKeptPick(sessionStorage.getItem(pickKey(id))))
  } catch {
    return null
  }
}

/** Keeps `pick` for approval `id` in this tab, so a load of the page, such as on the way back from the vault page, opens with it. */
export const keepPick = (id: string, pick: ApprovalPick): void => {
  try {
    sessionStorage.setItem(pickKey(id), JSON.stringify(pick))
  } catch {
    // Storage off: a load of the page opens as on every open.
  }
}

const pickKey = (id: string) => `scro.approval-pick.${id}`

/** Where the page goes after the person's decision: the next request, or the approvals list. */
export type NextStep = { readonly _tag: "Request"; readonly id: string } | { readonly _tag: "List" }

/** The next step the person's setting picks: the next request while one waits, else the list. */
export const nextStep = (detail: Pick<ApprovalDetail, "next" | "afterDecision">): NextStep =>
  detail.afterDecision === "next" && detail.next !== null ? { _tag: "Request", id: detail.next.id } : { _tag: "List" }

export type ApprovalPage =
  /**
   * `moveOn`: the person just decided this approval elsewhere, so a decided read moves on (`/approvals/<id>/next`).
   * `kept`: the pick this tab kept for the approval, which a pending read opens with while the options hold it.
   */
  | { readonly _tag: "Loading"; readonly moveOn: boolean; readonly kept: ApprovalPick | null }
  /**
   * Pending: the decision. `error` is a failed deny or hand-off, shown at the decision. `handedOffAt`: when the
   * person last handed it off to the vault page; until the watch ends, it reads the approval, and a decided read moves on.
   */
  | { readonly _tag: "Deciding"; readonly detail: ApprovalDetail; readonly error: string | null; readonly pick: ApprovalPick; readonly handedOffAt: number | null }
  /** A high-impact "Stop asking": the drafted change, read here before the vault page signs it (approval-options §6.6); `handedOffAt` as in Deciding. */
  | { readonly _tag: "PolicyReview"; readonly detail: ApprovalDetail; readonly pick: ApprovalPick; readonly review: StopAskingReply; readonly handedOffAt: number | null }
  /** `readable` says where a failed deny goes back to, with the pick it had. */
  | { readonly _tag: "Denying"; readonly detail: ApprovalDetail; readonly readable: boolean; readonly pick: ApprovalPick }
  /** Approved, used, denied or expired: the outcome and the next step. `next` is the next request when the setting opens it. */
  | { readonly _tag: "Decided"; readonly detail: ApprovalDetail; readonly next: ApprovalSummary | null }
  /** Decided by the person's own decision: the outcome in one line while the page leaves for `to`. */
  | { readonly _tag: "MovingOn"; readonly detail: ApprovalDetail; readonly to: NextStep }
  /** Pending, but this page cannot read its intent, so it offers only Deny. */
  | { readonly _tag: "Unreadable"; readonly detail: ApprovalDetail; readonly error: string | null }
  | { readonly _tag: "Failed"; readonly message: string; readonly moveOn: boolean; readonly kept: ApprovalPick | null }

export type ApprovalPageEvent =
  /** A read of the approval. `readable`: this page can show what the passkey would sign. */
  | { readonly _tag: "Read"; readonly detail: ApprovalDetail; readonly readable: boolean }
  | { readonly _tag: "ReadFailed"; readonly message: string }
  | { readonly _tag: "Retry" }
  /** The person picks an option of the approval question, or a choice under it. */
  | { readonly _tag: "Pick"; readonly pick: ApprovalPick }
  /** "Review the policy change" of a high-impact "Stop asking": the gate saved the draft. */
  | { readonly _tag: "Review"; readonly review: StopAskingReply }
  /** Back from the review to the question. */
  | { readonly _tag: "Back" }
  /** Review and approve, or sign, tapped at `at`: sent once the page is back in view from the vault page (C218), which starts the watch. */
  | { readonly _tag: "HandOff"; readonly at: number }
  | { readonly _tag: "HandOffFailed"; readonly message: string }
  /** Deny, or deny all from the agent. */
  | { readonly _tag: "Deny" }
  | { readonly _tag: "DenyFailed"; readonly message: string }
  /** The watch's 10 min after a hand-off ran out. */
  | { readonly _tag: "WatchEnded" }

type Move = Transition<ApprovalPage, ApprovalPageEvent>

/** Every legal move of the approval page. */
export const approvalTransitions: ReadonlyArray<Move> = [
  ["Loading", "Read", "Deciding"],
  ["Loading", "Read", "Decided"],
  ["Loading", "Read", "Unreadable"],
  ["Loading", "Read", "MovingOn"],
  ["Loading", "ReadFailed", "Failed"],
  ["Failed", "Retry", "Loading"],
  ["Deciding", "Read", "Deciding"],
  ["Deciding", "Read", "Decided"],
  ["Deciding", "Read", "Unreadable"],
  ["Deciding", "Read", "MovingOn"],
  ["Deciding", "Pick", "Deciding"],
  ["Deciding", "Review", "PolicyReview"],
  ["Deciding", "HandOff", "Deciding"],
  ["Deciding", "HandOffFailed", "Deciding"],
  ["Deciding", "Deny", "Denying"],
  ["Deciding", "WatchEnded", "Deciding"],
  ["PolicyReview", "Read", "PolicyReview"],
  ["PolicyReview", "Read", "Decided"],
  ["PolicyReview", "Read", "MovingOn"],
  ["PolicyReview", "Back", "Deciding"],
  ["PolicyReview", "HandOff", "PolicyReview"],
  ["PolicyReview", "WatchEnded", "PolicyReview"],
  ["Denying", "Read", "Denying"],
  ["Denying", "Read", "MovingOn"],
  ["Denying", "DenyFailed", "Deciding"],
  ["Denying", "DenyFailed", "Unreadable"],
  ["Unreadable", "Read", "Unreadable"],
  ["Unreadable", "Read", "Decided"],
  ["Unreadable", "Deny", "Denying"],
  ["Decided", "Read", "Decided"],
  ["MovingOn", "Read", "MovingOn"],
]

/**
 * The state a read leads to: the server's lifecycle, mapped to the screen,
 * with the pick kept while the options hold it, and the watch of a hand-off
 * since `handedOffAt` kept.
 */
const screenOf = (
  detail: ApprovalDetail,
  readable: boolean,
  error: string | null,
  pick: ApprovalPick = openingPick(detail.options),
  handedOffAt: number | null = null,
): ApprovalPage => {
  if (detail.status !== "pending") {
    const to = nextStep(detail)
    return { _tag: "Decided", detail, next: to._tag === "Request" ? detail.next : null }
  }
  const kept = pickHolds(detail.options, pick) ? pick : openingPick(detail.options)
  return readable ? { _tag: "Deciding", detail, error, pick: kept, handedOffAt } : { _tag: "Unreadable", detail, error }
}

/** A read after the person's own decision: decided, it moves on; still pending, the screen as `screenOf` maps it. */
const movedOn = (detail: ApprovalDetail, readable: boolean, pick?: ApprovalPick, handedOffAt: number | null = null): ApprovalPage =>
  detail.status !== "pending" ? { _tag: "MovingOn", detail, to: nextStep(detail) } : screenOf(detail, readable, null, pick, handedOffAt)

const step = (page: ApprovalPage, event: ApprovalPageEvent): ApprovalPage | undefined => {
  switch (page._tag) {
    case "Loading":
      if (event._tag !== "Read") return event._tag === "ReadFailed" ? { _tag: "Failed", message: event.message, moveOn: page.moveOn, kept: page.kept } : undefined
      return page.moveOn
        ? movedOn(event.detail, event.readable, page.kept ?? undefined)
        : screenOf(event.detail, event.readable, null, page.kept ?? undefined)
    case "Failed":
      return event._tag === "Retry" ? { _tag: "Loading", moveOn: page.moveOn, kept: page.kept } : undefined
    case "Deciding":
      switch (event._tag) {
        // Back from the vault page, a read that shows the approval decided moves on; one still pending keeps the page as it was.
        case "Read":
          return page.handedOffAt !== null
            ? movedOn(event.detail, event.readable, page.pick, page.handedOffAt)
            : screenOf(event.detail, event.readable, page.error, page.pick)
        case "Pick":
          return pickHolds(page.detail.options, event.pick) ? { ...page, pick: event.pick, error: null } : undefined
        case "Review":
          return { _tag: "PolicyReview", detail: page.detail, pick: page.pick, review: event.review, handedOffAt: page.handedOffAt }
        case "HandOff":
          return { ...page, error: null, handedOffAt: event.at }
        case "HandOffFailed":
          return { ...page, error: event.message }
        case "Deny":
          return { _tag: "Denying", detail: page.detail, readable: true, pick: page.pick }
        case "WatchEnded":
          return page.handedOffAt === null ? undefined : { ...page, handedOffAt: null }
        default:
          return undefined
      }
    case "PolicyReview":
      switch (event._tag) {
        case "Read":
          if (event.detail.status === "pending") return { ...page, detail: event.detail }
          return page.handedOffAt === null ? screenOf(event.detail, event.readable, null) : movedOn(event.detail, event.readable)
        case "Back":
          return { _tag: "Deciding", detail: page.detail, error: null, pick: page.pick, handedOffAt: page.handedOffAt }
        case "HandOff":
          return { ...page, handedOffAt: event.at }
        case "WatchEnded":
          return page.handedOffAt === null ? undefined : { ...page, handedOffAt: null }
        default:
          return undefined
      }
    case "Denying":
      // A read the page started before the deny may answer while it runs.
      if (event._tag === "Read") return event.detail.status === "pending" ? { ...page, detail: event.detail } : movedOn(event.detail, event.readable)
      if (event._tag === "DenyFailed") return screenOf(page.detail, page.readable, event.message, page.pick)
      return undefined
    case "Unreadable":
      if (event._tag === "Read") return screenOf(event.detail, false, page.error)
      if (event._tag === "Deny") return { _tag: "Denying", detail: page.detail, readable: false, pick: pickOnce }
      return undefined
    case "Decided":
      return event._tag === "Read" && event.detail.status !== "pending" ? screenOf(event.detail, event.readable, null) : undefined
    // The page leaves; a read that lands meanwhile, such as the second of two on return, changes nothing.
    case "MovingOn":
      return event._tag === "Read" ? page : undefined
  }
}

export const approvalFlow = uiFlow<ApprovalPage, ApprovalPageEvent>("approval", "Loading", approvalTransitions, step)

/** The reads each state keeps running: the watch after a hand-off, a read on return while the approval shows. */
export const approvalReads = (page: ApprovalPage): Reads => {
  switch (page._tag) {
    case "Deciding":
    case "PolicyReview":
      return page.handedOffAt === null ? onReturn : watchSince(page.handedOffAt)
    case "Decided":
    case "Unreadable":
      return onReturn
    case "Loading":
    case "Denying":
    case "Failed":
    case "MovingOn":
      return noReads
  }
}
