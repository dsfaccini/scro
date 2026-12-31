import { buildIntent, canonicalJson, defaultPolicy, evaluate } from "@scro/core/github"
import { assert, describe, it, vi } from "@effect/vitest"
import { Result } from "effect"
import { createMemoryHistory, createRouter, RouterContextProvider } from "@tanstack/react-router"
import { renderToStaticMarkup } from "react-dom/server"
import { routeTree } from "../routeTree.gen"
import { ApprovalScreen } from "../components/ApprovalScreen"
import type { ApprovalDetail, ApprovalOptions, StopAskingReply } from "../lib/approval-api"
import { endsAbout } from "../lib/duration"
import { type ApprovalPage, type ApprovalPageEvent, type ApprovalPick, approvalFlow, approvalReads, keepPick, keptPick, nextStep, pickHolds, pickOnce } from "./approval"
import { illegalMove, pathTo, readCommittedDecision } from "./flow"

// docs/design/ui-states.md §5.3: the table is the spec, so the tests read it.

const intent = buildIntent({
  agentId: "laptop",
  request: {
    method: "PUT",
    url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
    sentUrl: "https://api.github.com/repos/octo/hello/pulls/12/merge",
    bodyHmac: "0".repeat(64),
    bodyTruncated: false,
  },
  decision: evaluate(defaultPolicy(["octo"]), {
    agentId: "laptop",
    actions: [{ action: "pr.merge", targets: { repo: "octo/hello", pr: 12, base: "main", headSha: "a".repeat(40) }, unresolved: [] }],
  }),
  facts: [],
  agentText: [],
  credential: { id: "github-octo", owner: "octo" },
})

const detail = (overrides: Partial<ApprovalDetail> = {}): ApprovalDetail => ({
  id: "apr_aaaaaaaaaaaaaaaa",
  gate: "github",
  agentId: "laptop",
  status: "pending",
  createdAt: 0,
  waiting: true,
  deniedUntil: null,
  denyReason: null,
  expiredBy: null,
  blockedUntil: null,
  intent: Result.getOrThrow(canonicalJson(intent)),
  summary: "pr.merge octo/hello#12",
  view: [],
  grantAction: null,
  grantCap: null,
  grantWidths: [],
  noGrant: null,
  options: null,
  grant: null,
  settledBy: null,
  agentPending: [],
  group: [],
  repeatOf: null,
  askContext: null,
  next: null,
  afterDecision: "next",
  firstTime: { repos: ["octo/hello"], agent: false },
  previous: null,
  sameAddressAsAgent: "host",
  vaultUrl: null,
  ...overrides,
})

/** A merge's options (in-force-now §3.2): this merge only, merges into main until a time, or from now on. */
const options: ApprovalOptions = {
  once: "This merge only",
  forAWhile: {
    label: "Merges into main",
    widths: [
      {
        key: "anyPr",
        chip: "Any PR",
        reach: "merge any PR into main of octo/hello",
        stillAsks: ["PRs that change CI, build or dependency files", "PRs from forks"],
      },
    ],
    durations: [240, 60, 480, 1440],
    uses: 100,
    usesNoun: "merges",
    preselected: null,
  },
  stopAsking: {
    label: "Merges into main, from now on",
    reaches: [
      {
        reach: "repo",
        chip: "octo/hello",
        sentence: "Changes your policy: every agent, not only laptop, may merge PRs into the default branch of octo/hello until you change it back.",
        highImpact: true,
      },
      {
        reach: "owner",
        chip: "all of octo",
        sentence: "Changes your policy: every agent, not only laptop, may merge PRs into the default branch of every octo repo until you change it back.",
        highImpact: true,
      },
    ],
  },
}
const pending = detail({ options })
const approved = detail({ status: "approved", waiting: false })
/** Another agent's request that waits: the next request. */
const waitingNext = { id: "apr_bbbbbbbbbbbbbbbb", gate: "github", summary: "label.add octo/hello#13 lgtm", title: null, createdAt: 1, waiting: true }
const forAWhile: ApprovalPick = { _tag: "ForAWhile", key: "anyPr", minutes: 240 }
const review: StopAskingReply = {
  standingDenies: [],
  draftId: "d1",
  vaultUrl: "https://vault.example/",
  highImpact: true,
  version: 8,
  loosening: ["pr.merge on octo/hello, base main: ask → allow"],
  warnings: [],
}

/** One fixture per state; the type makes the list complete. */
const states: { readonly [K in ApprovalPage["_tag"]]: Extract<ApprovalPage, { readonly _tag: K }> } = {
  Loading: { _tag: "Loading", moveOn: false, kept: null },
  Deciding: { _tag: "Deciding", detail: pending, error: null, pick: pickOnce, handedOffAt: null },
  PolicyReview: { _tag: "PolicyReview", detail: pending, pick: { _tag: "StopAsking", reach: "repo" }, review, handedOffAt: null },
  Denying: { _tag: "Denying", detail: pending, pick: pickOnce, readable: true },
  Decided: { _tag: "Decided", detail: approved, next: null },
  MovingOn: { _tag: "MovingOn", detail: approved, to: { _tag: "List" } },
  Unreadable: { _tag: "Unreadable", detail: pending, error: null },
  Failed: { _tag: "Failed", message: "scro did not answer. Check your connection, then try again.", moveOn: false, kept: null },
}

/** The events, with a read of each kind of answer. */
const events = {
  "Read pending": { _tag: "Read", detail: pending, readable: true },
  "Read pending unreadable": { _tag: "Read", detail: pending, readable: false },
  "Read approved": { _tag: "Read", detail: approved, readable: true },
  ReadFailed: { _tag: "ReadFailed", message: "scro did not answer." },
  Retry: { _tag: "Retry" },
  Pick: { _tag: "Pick", pick: forAWhile },
  Review: { _tag: "Review", review },
  Back: { _tag: "Back" },
  HandOff: { _tag: "HandOff", at: 2 },
  HandOffFailed: { _tag: "HandOffFailed", message: "no vault page address" },
  Deny: { _tag: "Deny" },
  DenyFailed: { _tag: "DenyFailed", message: "scro did not answer." },
  WatchEnded: { _tag: "WatchEnded" },
} satisfies Record<string, ApprovalPageEvent>
type EventName = keyof typeof events

/** Deciding, back from the vault page after the hand-off tapped at 2: the watch reads the approval. */
const handedOff: ApprovalPage = { _tag: "Deciding", detail: pending, error: null, pick: forAWhile, handedOffAt: 2 }

/** Where each state goes on each event; a missing event is an illegal move. */
const expected: { readonly [K in ApprovalPage["_tag"]]: Partial<Record<EventName, ApprovalPage["_tag"]>> } = {
  Loading: { "Read pending": "Deciding", "Read pending unreadable": "Unreadable", "Read approved": "Decided", ReadFailed: "Failed" },
  Failed: { Retry: "Loading" },
  Deciding: {
    "Read pending": "Deciding",
    "Read pending unreadable": "Unreadable",
    "Read approved": "Decided",
    Pick: "Deciding",
    Review: "PolicyReview",
    HandOff: "Deciding",
    HandOffFailed: "Deciding",
    Deny: "Denying",
  },
  PolicyReview: {
    "Read pending": "PolicyReview",
    "Read pending unreadable": "PolicyReview",
    "Read approved": "Decided",
    Back: "Deciding",
    HandOff: "PolicyReview",
  },
  Denying: { "Read pending": "Denying", "Read pending unreadable": "Denying", "Read approved": "MovingOn", DenyFailed: "Deciding" },
  Unreadable: { "Read pending": "Unreadable", "Read pending unreadable": "Unreadable", "Read approved": "Decided", Deny: "Denying" },
  Decided: { "Read approved": "Decided" },
  MovingOn: { "Read pending": "MovingOn", "Read pending unreadable": "MovingOn", "Read approved": "MovingOn" },
}

const tags = Object.keys(states).filter((t): t is ApprovalPage["_tag"] => t in states)
const names = Object.keys(events).filter((n): n is EventName => n in events)

describe("the approval page's flow (ui-states §4.2)", () => {
  for (const from of tags) {
    for (const name of names) {
      const to = expected[from][name]
      it(`${from} --${name}--> ${to ?? "rejected"}`, () => {
        assert.strictEqual(approvalFlow.next(states[from], events[name])?._tag, to)
      })
    }
  }

  it("holds every move of its table in the expectations above, and only those", () => {
    const driven = new Set(tags.flatMap((from) => names.flatMap((name) => {
      const to = expected[from][name]
      return to === undefined ? [] : [`${from} ${events[name]._tag} ${to}`]
    })))
    // The tests of a failed deny of an unreadable approval, of /approvals/<id>/next and of the way back from the vault page, below, drive these.
    driven.add("Denying DenyFailed Unreadable")
    driven.add("Loading Read MovingOn")
    driven.add("Deciding Read MovingOn")
    driven.add("Deciding WatchEnded Deciding")
    driven.add("PolicyReview Read MovingOn")
    driven.add("PolicyReview WatchEnded PolicyReview")
    assert.deepStrictEqual([...driven].toSorted(), approvalFlow.transitions.map((t) => t.join(" ")).toSorted())
  })

  it("reaches every state from Loading, and leaves every state but Decided and MovingOn, whose page leaves", () => {
    for (const tag of tags) assert.isDefined(pathTo(approvalFlow, tag), tag)
    const leaving = new Set(approvalFlow.transitions.filter(([f, , t]) => f !== t).map(([f]) => f))
    assert.deepStrictEqual(tags.filter((t) => !leaving.has(t)), ["Decided", "MovingOn"])
  })

  it("C217: the person's decision moves on to the next request, or to the list, as the setting says", () => {
    const decidedHere = (shown: ApprovalDetail) => approvalFlow.next(handedOff, { _tag: "Read", detail: shown, readable: true })
    assert.deepStrictEqual(decidedHere(detail({ status: "approved", waiting: false, next: waitingNext })), {
      _tag: "MovingOn",
      detail: detail({ status: "approved", waiting: false, next: waitingNext }),
      to: { _tag: "Request", id: waitingNext.id },
    })
    const listed = decidedHere(detail({ status: "approved", waiting: false, next: waitingNext, afterDecision: "list" }))
    assert.deepStrictEqual(listed?._tag === "MovingOn" ? listed.to : undefined, { _tag: "List" })
    const denied = approvalFlow.next(states.Denying, { _tag: "Read", detail: detail({ status: "denied", waiting: false, next: waitingNext }), readable: true })
    assert.deepStrictEqual(denied?._tag === "MovingOn" ? denied.to : undefined, { _tag: "Request", id: waitingNext.id })
    assert.deepStrictEqual(nextStep({ next: null, afterDecision: "next" }), { _tag: "List" })
  })

  it("C217: /approvals/<id>/next moves on from a decided read, and opens a pending one on This request only", () => {
    const back: ApprovalPage = { _tag: "Loading", moveOn: true, kept: null }
    assert.strictEqual(approvalFlow.next(back, events["Read approved"])?._tag, "MovingOn")
    const asked = approvalFlow.next(back, events["Read pending"])
    assert.deepStrictEqual(asked?._tag === "Deciding" ? asked.pick : undefined, pickOnce)
    const kept = approvalFlow.next({ ...back, kept: forAWhile }, events["Read pending"])
    assert.deepStrictEqual(kept?._tag === "Deciding" ? kept.pick : undefined, forAWhile)
    const failed = approvalFlow.next(back, events.ReadFailed)
    assert.deepStrictEqual(failed === undefined ? undefined : approvalFlow.next(failed, events.Retry), back)
  })

  it("C217: a decided approval opened by its address stays, with the next request only when the setting opens it", () => {
    const opened = (shown: ApprovalDetail) => approvalFlow.next(states.Loading, { _tag: "Read", detail: shown, readable: true })
    const next = opened(detail({ status: "denied", waiting: false, next: waitingNext }))
    assert.deepStrictEqual(next?._tag === "Decided" ? next.next : undefined, waitingNext)
    const list = opened(detail({ status: "denied", waiting: false, next: waitingNext, afterDecision: "list" }))
    assert.deepStrictEqual(list?._tag === "Decided" ? list.next : undefined, null)
  })

  it("a failed deny of an unreadable approval goes back to it, with the error", () => {
    const back = approvalFlow.next({ _tag: "Denying", detail: pending, pick: pickOnce, readable: false }, events.DenyFailed)
    assert.deepStrictEqual(back, { _tag: "Unreadable", detail: pending, error: "scro did not answer." })
  })

  it("C-approval-page-return: back from the vault page, the page as it was, pick changeable, while the watch reads it", () => {
    const deciding: ApprovalPage = { ...states.Deciding, pick: forAWhile }
    assert.deepStrictEqual(approvalFlow.next(deciding, events.HandOff), handedOff)
    const shorter = approvalFlow.next(handedOff, { _tag: "Pick", pick: { ...forAWhile, minutes: 60 } })
    assert.deepStrictEqual(shorter, { ...handedOff, pick: { ...forAWhile, minutes: 60 } })
    const waiting = detail({ waiting: false, options })
    assert.deepStrictEqual(approvalFlow.next(handedOff, { _tag: "Read", detail: waiting, readable: true }), { ...handedOff, detail: waiting })
    assert.deepStrictEqual(approvalReads(handedOff), { _tag: "Watch", since: 2 })
    assert.deepStrictEqual(approvalFlow.next(handedOff, events.WatchEnded), deciding)
    assert.isUndefined(approvalFlow.next(deciding, events.WatchEnded))
    const reviewing: ApprovalPage = { ...states.PolicyReview, handedOffAt: 2 }
    assert.deepStrictEqual(approvalFlow.next(states.PolicyReview, events.HandOff), reviewing)
    assert.deepStrictEqual(approvalReads(reviewing), { _tag: "Watch", since: 2 })
    assert.strictEqual(approvalFlow.next(reviewing, events["Read approved"])?._tag, "MovingOn")
    assert.deepStrictEqual(approvalFlow.next(reviewing, events.WatchEnded), states.PolicyReview)
    for (const tag of ["Deciding", "Decided", "Unreadable", "PolicyReview"] as const) assert.deepStrictEqual(approvalReads(states[tag]), { _tag: "OnReturn" })
    for (const tag of ["Loading", "Denying", "Failed", "MovingOn"] as const) assert.deepStrictEqual(approvalReads(states[tag]), { _tag: "None" })
  })

  it("C-sentence-approval-form: a failed deny goes back to the approval with the pick the person had made", () => {
    const denying = approvalFlow.next({ ...states.Deciding, pick: forAWhile }, events.Deny)
    const back = denying === undefined ? undefined : approvalFlow.next(denying, events.DenyFailed)
    assert.deepStrictEqual(back, { ...states.Deciding, pick: forAWhile, error: "scro did not answer." })
  })

  it("C-approval-page-return: a load of the page opens with the pick this tab kept, while the options hold it", () => {
    const store = new Map<string, string>()
    globalThis.sessionStorage = {
      getItem: (key) => store.get(key) ?? null,
      setItem: (key, value) => store.set(key, value),
      removeItem: (key) => store.delete(key),
      clear: () => store.clear(),
      key: () => null,
      get length() {
        return store.size
      },
    }
    assert.isNull(keptPick(pending.id))
    keepPick(pending.id, { ...forAWhile, minutes: 37 })
    assert.deepStrictEqual(keptPick(pending.id), { ...forAWhile, minutes: 37 })
    assert.isNull(keptPick("apr_bbbbbbbbbbbbbbbb"))
    store.set(`scro.approval-pick.${pending.id}`, '{"_tag":"ForAWhile","key":"anyPr"}')
    assert.isNull(keptPick(pending.id))
    // A tab an older version left open kept a wider pick: it opens as the same pick without what that let through.
    store.set(`scro.approval-pick.${pending.id}`, '{"_tag":"ForAWhile","key":"anyPr","minutes":37,"letThrough":true}')
    assert.deepStrictEqual(keptPick(pending.id), { ...forAWhile, minutes: 37 })
    const loading: ApprovalPage = { _tag: "Loading", moveOn: false, kept: { ...forAWhile, minutes: 37 } }
    const opened = approvalFlow.next(loading, events["Read pending"])
    assert.deepStrictEqual(opened?._tag === "Deciding" ? opened.pick : undefined, { ...forAWhile, minutes: 37 })
    const tooLong = approvalFlow.next({ ...loading, kept: { ...forAWhile, minutes: 1441 } }, events["Read pending"])
    assert.deepStrictEqual(tooLong?._tag === "Deciding" ? tooLong.pick : undefined, pickOnce)
    Reflect.deleteProperty(globalThis, "sessionStorage")
  })

  it("approval-options §6.3: a grant of any whole number of minutes up to the cap, none over it", () => {
    for (const minutes of [1, 15, 37, 1440]) assert.isTrue(pickHolds(options, { ...forAWhile, minutes }), String(minutes))
    for (const minutes of [0, 1441, 1.5]) assert.isFalse(pickHolds(options, { ...forAWhile, minutes }), String(minutes))
  })

  it("ui-states §4.12: This request only on every open; the pick kept when the sheet closes, and when the review goes back", () => {
    const opened = approvalFlow.next(states.Loading, events["Read pending"])
    assert.deepStrictEqual(opened?._tag === "Deciding" ? opened.pick : undefined, pickOnce)
    const back = approvalFlow.next(handedOff, events.WatchEnded)
    assert.deepStrictEqual(back?._tag === "Deciding" ? back.pick : undefined, forAWhile)
    const fromReview = approvalFlow.next(states.PolicyReview, events.Back)
    assert.deepStrictEqual(fromReview?._tag === "Deciding" ? fromReview.pick : undefined, { _tag: "StopAsking", reach: "repo" })
  })

  it("C351: a Cloudflare deploy's approval opens with its preselected width picked at the cap; a re-read keeps the person's own pick", () => {
    if (options.forAWhile === null) return assert.fail("no grant option")
    const deploy = detail({ options: { ...options, forAWhile: { ...options.forAWhile, preselected: { key: "anyPr", minutes: 1440 } } } })
    const opened = approvalFlow.next(states.Loading, { _tag: "Read", detail: deploy, readable: true })
    assert.deepStrictEqual(opened?._tag === "Deciding" ? opened.pick : undefined, { _tag: "ForAWhile", key: "anyPr", minutes: 1440 })
    const once = opened === undefined ? undefined : approvalFlow.next(opened, { _tag: "Pick", pick: pickOnce })
    const reread = once === undefined ? undefined : approvalFlow.next(once, { _tag: "Read", detail: deploy, readable: true })
    assert.deepStrictEqual(reread?._tag === "Deciding" ? reread.pick : undefined, pickOnce)
  })

  it("refuses a pick the options do not hold, and drops one a read no longer offers", () => {
    assert.isUndefined(approvalFlow.next(states.Deciding, { _tag: "Pick", pick: { ...forAWhile, minutes: 1441 } }))
    assert.isUndefined(approvalFlow.next(states.Deciding, { _tag: "Pick", pick: { _tag: "StopAsking", reach: "outsideOwners" } }))
    const picked: ApprovalPage = { _tag: "Deciding", detail: pending, error: null, pick: forAWhile, handedOffAt: null }
    const narrowed = approvalFlow.next(picked, { _tag: "Read", detail: detail({ options: { ...options, forAWhile: null } }), readable: true })
    assert.deepStrictEqual(narrowed?._tag === "Deciding" ? narrowed.pick : undefined, pickOnce)
  })

  it("names a rejected move by flow, event and state", () => {
    assert.strictEqual(illegalMove("approval", "Decided", "Deny"), "ui flow approval: no Deny from Decided")
  })
})

describe("the approval page's screens (ui-states §5.3, R5, R6)", () => {
  const testRouter = createRouter({ routeTree, history: createMemoryHistory({ initialEntries: ["/"] }) })
  const screen = (page: ApprovalPage) =>
    renderToStaticMarkup(
      <RouterContextProvider router={testRouter}>
        <ApprovalScreen
          page={page}
          deciding={{
            onApprove: () => undefined,
            onApproveGroup: () => undefined,
            onDeny: () => undefined,
            onLiftBlock: () => undefined,
            onPick: () => undefined,
            onSign: () => undefined,
            onBack: () => undefined,
            onEndGrant: () => undefined,
          }}
          onRetry={() => undefined}
          desktop={false}
        />
      </RouterContextProvider>,
    )
  const actions = (html: string) => (html.match(/<(button|a) /g) ?? []).length
  /** A button that approves or hands off to approve. */
  const approveButton = /<button[^>]*>(?:<svg[^]*?<\/svg>)?[^<]*(?:approve|vault page)/i

  it("Decided: the outcome first, no Approve and no warning of the decision, and the next step", () => {
    for (const shown of [approved, detail({ status: "denied", waiting: false }), detail({ status: "expired", waiting: false })]) {
      const html = screen({ _tag: "Decided", detail: shown, next: null })
      assert.notMatch(html, approveButton)
      assert.notMatch(html, /You are approving from|A first time/)
      assert.isBelow(html.indexOf('role="status"'), html.indexOf("<h1"))
      assert.isAtLeast(actions(html), 1)
    }
  })

  it("MovingOn: what the person decided, in one line, and no Approve", () => {
    const html = screen({ _tag: "MovingOn", detail: detail({ status: "denied", waiting: false }), to: { _tag: "List" } })
    assert.strictEqual(html, '<p role="status" class="decided-line">Denied <code>pr.merge octo/hello#12</code>.</p>')
  })

  it("Failed: what failed and Try again, and no Approve", () => {
    const html = screen(states.Failed)
    assert.include(html, "scro did not answer.")
    assert.include(html, ">Try again</button>")
    assert.notMatch(html, approveButton)
  })

  it("Unreadable: why the page cannot show it, and Deny, never Approve", () => {
    const html = screen({ _tag: "Unreadable", detail: pending, error: null })
    assert.include(html, "This page cannot read this request, so it cannot show what you would sign.")
    assert.include(html, "</svg>Deny</button>")
    assert.notMatch(html, approveButton)
  })

  it("Deciding: the sentence with just once picked; what still asks and Approve follow the pick", () => {
    const pinnedMidday = new Date(2026, 5, 15, 12, 0, 0)
    vi.useFakeTimers()
    vi.setSystemTime(pinnedMidday)
    try {
      const html = screen(states.Deciding)
      assert.include(html, '<h1 class="ask-sentence">Let ')
      assert.match(html, /<option value="0" selected="">just once<\/option>/)
      assert.include(html, ">from now on (changes your policy)</option>")
      assert.include(html, ">Review and approve</button>")
      assert.notInclude(html, "still ask")
      const granted = screen({ ...states.Deciding, pick: forAWhile })
      assert.include(granted, "merge any PR into main of octo/hello")
      assert.include(granted, `<b translate="no">until ${endsAbout(240, pinnedMidday.getTime())}</b>`)
      assert.include(granted, '<b translate="no">100 times</b>')
      assert.include(granted, "Pull requests that change CI, build or dependency files, or come from forks, still ask.")
      assert.include(granted, ">Review and approve</button>")
      const stop = screen({ ...states.Deciding, pick: { _tag: "StopAsking", reach: "owner" } })
      assert.include(stop, ">Review the policy change</button>")
      assert.include(stop, "every octo repo until you change it back.")
      assert.include(stop, "Only you can make this change.")
    } finally {
      vi.useRealTimers()
    }
  })

  it("PolicyReview: the change and Sign version 8 on the vault page, and Back", () => {
    const html = screen(states.PolicyReview)
    assert.include(html, "pr.merge on octo/hello, base main: ask → allow")
    assert.include(html, ">Sign version 8 on the vault page</button>")
    assert.include(html, ">Back</button>")
  })

  it("Decided: a grant in force with End now, and what settled an approval", () => {
    const granted = screen({
      _tag: "Decided",
      detail: detail({ status: "consumed", waiting: false, grant: { id: "gr_1", text: "pr.merge in octo/hello: base main", reach: "merge any PR into main of octo/hello", expiresAt: 0 } }),
      next: null,
    })
    assert.include(granted, "may merge any PR into main of octo/hello until")
    assert.include(granted, ">End</button>")
    const settled = screen({ _tag: "Decided", detail: detail({ status: "settled", waiting: false, settledBy: "your policy now allows it" }), next: null })
    assert.include(settled, "Went through: your policy now allows it.")
    const withdrawn = screen({ _tag: "Decided", detail: detail({ status: "withdrawn", waiting: false }), next: null })
    assert.include(withdrawn, "Withdrawn by the agent.")
  })

  it("Deciding, back from the vault page: the same screen as before the tap, the pick changeable; Denying disables the decision", () => {
    assert.include(screen({ ...states.Deciding, detail: detail() }), ">Review and approve</button>")
    const before = screen({ ...handedOff, handedOffAt: null })
    assert.strictEqual(screen(handedOff), before)
    assert.notInclude(before, "Open the vault page again")
    assert.notInclude(before, "This page updates itself.")
    assert.match(before, /<h1 class="ask-sentence">/)
    const denying = screen(states.Denying)
    assert.match(denying, /disabled="">Deny<\/button>/)
  })

  it("readCommittedDecision retries stale pending reads and transient readback failures without exhausting early", async () => {
    const noDelay = () => Promise.resolve()
    let exhausted = 0

    // 1. Stale pre-deny pending read on initial attempt, decided on retry.
    let retryCalls = 0
    const afterStale = await readCommittedDecision({
      readInitial: async () => ({ status: "pending" }),
      readRetry: async () => {
        retryCalls += 1
        return { status: "denied" }
      },
      onExhausted: () => {
        exhausted += 1
      },
      delay: noDelay,
    })
    assert.deepStrictEqual(afterStale, { status: "denied" })
    assert.strictEqual(retryCalls, 1)
    assert.strictEqual(exhausted, 0)

    // 2. Transient readback error after committed deny recovers on retry.
    let errRetries = 0
    const afterTransient = await readCommittedDecision({
      readInitial: async () => {
        throw new Error("transient readback error")
      },
      readRetry: async () => {
        errRetries += 1
        return { status: "denied" }
      },
      onExhausted: () => {
        exhausted += 1
      },
      delay: noDelay,
    })
    assert.deepStrictEqual(afterTransient, { status: "denied" })
    assert.strictEqual(errRetries, 1)
    assert.strictEqual(exhausted, 0)

    // 3. Persistent error invokes onExhausted once after all attempts.
    let lastError: unknown
    const failed = await readCommittedDecision({
      readInitial: async () => {
        throw new Error("offline")
      },
      readRetry: async () => {
        throw new Error("still offline")
      },
      onExhausted: (cause) => {
        exhausted += 1
        lastError = cause
      },
      delay: noDelay,
    })
    assert.isUndefined(failed)
    assert.strictEqual(exhausted, 1)
    assert.isTrue(lastError instanceof Error && lastError.message === "still offline")

    // 4. Persistently pending readback invokes onExhausted instead of stalling forever.
    let pendingExhausted: unknown
    const stillPending = await readCommittedDecision({
      readInitial: async () => ({ status: "pending" }),
      readRetry: async () => ({ status: "pending" }),
      onExhausted: (cause) => {
        pendingExhausted = cause
      },
      delay: noDelay,
    })
    assert.isUndefined(stillPending)
    assert.isTrue(pendingExhausted instanceof Error && pendingExhausted.message === "approval still pending")

    // 5. Stops without further retries or onExhausted once shouldContinue() becomes false.
    let stoppedInitialCalls = 0
    let stoppedRetryCalls = 0
    let stoppedDelayCalls = 0
    let stoppedExhausted = 0
    const alreadyStopped = await readCommittedDecision({
      readInitial: async () => {
        stoppedInitialCalls += 1
        return { status: "pending" }
      },
      readRetry: async () => {
        stoppedRetryCalls += 1
        return { status: "denied" }
      },
      shouldContinue: () => false,
      onExhausted: () => {
        stoppedExhausted += 1
      },
      delay: async () => {
        stoppedDelayCalls += 1
      },
    })
    assert.isUndefined(alreadyStopped)
    assert.strictEqual(stoppedInitialCalls, 0)
    assert.strictEqual(stoppedRetryCalls, 0)
    assert.strictEqual(stoppedDelayCalls, 0)
    assert.strictEqual(stoppedExhausted, 0)

    let activeOnError = true
    let errDelayCalls = 0
    let errStoppedRetries = 0
    let errStoppedExhausted = 0
    const stoppedAfterError = await readCommittedDecision({
      readInitial: async () => {
        activeOnError = false
        throw new Error("aborted during navigation")
      },
      readRetry: async () => {
        errStoppedRetries += 1
        return { status: "denied" }
      },
      shouldContinue: () => activeOnError,
      onExhausted: () => {
        errStoppedExhausted += 1
      },
      delay: async () => {
        errDelayCalls += 1
      },
    })
    assert.isUndefined(stoppedAfterError)
    assert.strictEqual(errDelayCalls, 0)
    assert.strictEqual(errStoppedRetries, 0)
    assert.strictEqual(errStoppedExhausted, 0)

    let activeDuringDelay = true
    let delayStoppedRetries = 0
    let delayStoppedExhausted = 0
    const stoppedDuringDelay = await readCommittedDecision({
      readInitial: async () => ({ status: "pending" }),
      readRetry: async () => {
        delayStoppedRetries += 1
        return { status: "denied" }
      },
      shouldContinue: () => activeDuringDelay,
      onExhausted: () => {
        delayStoppedExhausted += 1
      },
      delay: async () => {
        activeDuringDelay = false
      },
    })
    assert.isUndefined(stoppedDuringDelay)
    assert.strictEqual(delayStoppedRetries, 0)
    assert.strictEqual(delayStoppedExhausted, 0)
  })
})
