/**
 * The approval page's options for a gate other than GitHub
 * (`docs/design/approval-options.md` §6.1, §7; `docs/design/gate-parity.md`
 * G1, G2): "just once"; "Requests like this, until 18:40", a grant
 * over the vault page's offer; and "Requests like this, from now on", a
 * policy change at each reach the gate drafts. Each is built from the
 * classified action, never from the agent's text. GitHub's are
 * `../github/approval-options.ts`.
 */
import { actionLabel, canScopeRuleToAgent, grantDurationsOf, type GrantLimit, type GrantOffer, namedTarget, operationSentence, type OperationWords, type ReachPhrase, revealInvisible, ruleSentence, type ScopeAxis, type Sentence, type TeardownCreate, teardownSentence, teardownStillAsks, teardownWidth, titleSentence, titleWords, type ViewSection } from "@scro/core"
import type { ApprovalOptions, StopAskingMachineOption, StopAskingReach } from "../../lib/approval-api"
import { formatCapLimit, formatCapReason } from "../../lib/cap-reason"

/**
 * The policy's grant durations (15 min, 1 h, 4 h, 8 h and 24 h unless it sets
 * its own), those under the cap, and the cap itself (approval-options §6.3,
 * C-grant-duration-choices, C-policy-grant-durations). The first is the one
 * the page picks: 4 h when it is one of them, else 1 h, else the longest up to
 * 4 h, else the shortest.
 */
export const durationsUnder = (cap: number, grantDurations: ReadonlyArray<number> | undefined): ReadonlyArray<number> => {
  const offered = [...grantDurationsOf(grantDurations === undefined ? {} : { grantDurations }).filter((m) => m < cap), cap]
  const first = [240, 60].find((m) => offered.includes(m)) ?? offered.findLast((m) => m <= 240) ?? Math.min(...offered)
  return [first, ...offered.filter((m) => m !== first)]
}

/**
 * The words of an operation gate's one asked action: its title says the
 * operation, and its summary, `d1.query on d1/app-db`, what it acts on.
 * `undefined` when the summary names no target.
 */
export const operationOf = (
  action: { readonly action: string; readonly operation?: string },
  view: ReadonlyArray<ViewSection>,
  summary: string,
  phrases: Readonly<Partial<Record<string, ReachPhrase>>> = {},
  names: Readonly<Record<string, string>> = {},
): OperationWords | undefined => {
  const start = `${actionLabel(action)} on `
  const title = view[0]?.title
  return title === undefined || !summary.startsWith(start) ? undefined : { action: action.action, operation: titleWords(title), target: namedTarget(names, summary.slice(start.length)), any: phrases[action.action] }
}

/** The words of a teardown width: the request's own sentence, then what is deleted (C-tracked-create-teardown). */
export const teardownWords = (create: TeardownCreate, operation: OperationWords | undefined, view: ReadonlyArray<ViewSection>, summary: string, reach: string, cap: GrantLimit) => ({
  chip: "Delete it later",
  reach,
  parts: teardownSentence(operation === undefined ? titleSentence(view[0]?.title ?? summary) : operationSentence(operation), create.noun),
  cap,
})

/** One "from now on" draft, in words. */
export interface GateReachWords {
  readonly reach: StopAskingReach["reach"]
  /** The chip: `worker/api`, `whole account`. */
  readonly chip: string
  /** What the rule lets every agent do, after "may": `do d1.query on d1/x in account 1a2b`. */
  readonly may: string
  /** The approval sentence of this reach, where `ruleSentence` of the action has no words for it. */
  readonly parts?: Sentence
  /** What still asks after this policy change, one phrase each. */
  readonly stillAsks?: ReadonlyArray<string>
  /** The targets scro could not read, which the rule leaves out. */
  readonly anyOf: ReadonlyArray<string>
  /** Only the person may make it: the approval page shows the change before the vault page. */
  readonly highImpact: boolean
}

/**
 * The options of one approval; `null` when it offers neither a grant nor a
 * policy change, so the page approves once only. `width` gives each offered
 * width its chip and what the grant lets the agent do; `preselected` is the
 * width the page opens with picked, at the cap, and why.
 */
export const gateApprovalOptions = (input: {
  readonly agentId: string
  /** The asked action, which a draft's default sentence covers every operation of. */
  readonly action: string
  /** What a yes to any request of the action lets the agent do. */
  readonly phrase?: ReachPhrase | undefined
  readonly offer: GrantOffer | null
  /** The policy's own grant durations; `undefined` for the defaults. */
  readonly grantDurations: ReadonlyArray<number> | undefined
  readonly grantLabel?: string
  readonly capReason?: string | undefined
  readonly width: (width: string) => { readonly chip: string; readonly reach: string; readonly parts?: Sentence; readonly cap?: GrantLimit; readonly tone?: "info" | "warning" | "danger" } | undefined
  readonly preselected: { readonly width: string; readonly why: string } | undefined
  readonly drafts: ReadonlyArray<GateReachWords>
  readonly scopeAxes?: ReadonlyArray<ScopeAxis> | undefined
}): ApprovalOptions | null => {
  const { offer } = input
  const widths =
    offer === null
      ? []
      : offer.choices.flatMap((choice) => {
          const words = input.width(choice.width)
          if (words === undefined) return []
          const cap = words.cap ?? choice.cap
          const effectiveCap = cap ?? offer.cap
          const widthCapReason =
            choice.width === teardownWidth
              ? `The delete is capped at ${formatCapLimit(effectiveCap)}, as your policy caps any grant of it.`
              : input.capReason === undefined ? undefined : formatCapReason(input.capReason, effectiveCap)
          return [
            {
              key: choice.width,
              chip: words.chip,
              reach: words.reach,
              ...(words.parts === undefined ? {} : { parts: words.parts }),
              ...(cap === undefined ? {} : { cap }),
              ...(widthCapReason === undefined ? {} : { capReason: widthCapReason }),
              ...(words.tone === undefined ? {} : { tone: words.tone }),
              ...(choice.width === teardownWidth ? { teardown: true } : {}),
              stillAsks: choice.width === teardownWidth ? teardownStillAsks : [],
            },
          ]
        })
  const preselectedWidth = input.preselected === undefined ? undefined : widths.find((w) => w.key === input.preselected?.width)
  const forAWhile =
    offer === null || widths.length === 0
      ? null
      : {
          label: input.grantLabel ?? "Requests like this",
          widths,
          durations: durationsUnder(offer.cap.minutes, input.grantDurations),
          ...(input.grantDurations === undefined ? {} : { grantDurations: input.grantDurations }),
          uses: offer.cap.uses,
          usesNoun: "uses",
          ...(input.capReason === undefined ? {} : { capReason: formatCapReason(input.capReason, offer.cap) }),
          ...(offer.group === undefined ? {} : { group: offer.group }),
          preselected:
            input.preselected !== undefined && preselectedWidth !== undefined
              ? {
                  key: input.preselected.width,
                  minutes: preselectedWidth.cap?.minutes ?? offer.choices.find((c) => c.width === preselectedWidth.key)?.cap?.minutes ?? offer.cap.minutes,
                  why: input.preselected.why,
                }
              : null,
        }
  const shownAgent = revealInvisible(input.agentId)
  const reaches = input.drafts.map((draft) => {
    const anyText =
      draft.anyOf.length === 0
        ? ""
        : ` It reaches any ${draft.anyOf.join(", any ")}: scro could not read ${draft.anyOf.length === 1 ? "it" : "them"}.`
    const everySentence = `Changes your policy: every agent, not only ${shownAgent}, may ${draft.may} until you change it back.${anyText}`
    const machines: ReadonlyArray<StopAskingMachineOption> = [
      ...(canScopeRuleToAgent(input.agentId)
        ? [
            {
              reach: "thisMachine" as const,
              chip: `Only ${shownAgent}`,
              sentence: `Changes your policy: only ${shownAgent} may ${draft.may} until you change it back.${anyText}`,
            },
          ]
        : []),
      {
        reach: "everyMachine" as const,
        chip: "Every machine",
        sentence: everySentence,
      },
    ]
    return {
      reach: draft.reach,
      chip: draft.chip,
      sentence: everySentence,
      parts: draft.parts ?? ruleSentence(input.action, draft.may, input.phrase),
      ...(draft.stillAsks === undefined || draft.stillAsks.length === 0 ? {} : { stillAsks: draft.stillAsks }),
      ...(anyText === "" ? {} : { note: anyText.trim() }),
      highImpact: draft.highImpact,
      machines,
    }
  })
  if (forAWhile === null && reaches.length === 0) return null
  return {
    once: "This request only",
    forAWhile,
    stopAsking:
      reaches.length === 0
        ? null
        : {
            label: "Requests like this, from now on",
            summary: canScopeRuleToAgent(input.agentId)
              ? `Only ${shownAgent} or every machine, until you change it back.`
              : `Every machine, until you change it back.`,
            reaches,
          },
    ...(input.scopeAxes === undefined || input.scopeAxes.length === 0 ? {} : { scopeAxes: input.scopeAxes }),
  }
}
