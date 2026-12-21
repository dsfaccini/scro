/**
 * The GitHub gate's presenter (C12, `gate/docs/design/vault-page-rendering.md`
 * §4): labels and order for what the vault page shows of an approval, a grant
 * choice, a policy version and a frozen-branch lift. Every item is a JSON
 * Pointer into the signed bytes; the page shows the value there, and every
 * leaf no item names under "Also signed".
 */
import {
  actionLabel,
  actions,
  approvalTitle,
  boundText,
  diffLoosens,
  type ExclusionKey,
  type GatePresenter,
  GrantWidth,
  type Intent,
  type IntentAction,
  intentOperationWords,
  operationFactKey,
  pointerToken,
  policyDiff,
  renderBounds,
  requestBodyItem,
  secretPayloadFactKey,
  targetKeys,
  targetLabels,
  type ViewItem,
  type Tone,
  type ViewSection,
} from "@scro/core/github"
import { unshownItem, unshownKey } from "@scro/core"
import { agentTextSource, factSource, factSourceLabels, type FactSource } from "../../lib/github-fact-source"
import { grantReach, grantStillAsks, stillAsksWords } from "../../lib/grant-words"
import { addedRules, changeLines, ruleLine, ruleLoopholes } from "../../lib/policy-view"
import type { GithubGateTypes } from "./gate"

const label = (text: string) => boundText(text, renderBounds.label)
const factSources: ReadonlyArray<FactSource> = ["lookup", "request", "other"]

/** The action at `/actions/{i}`: its name, operation, the items `request` gives, its mode and each target it names. */
const actionItems = (i: number, action: IntentAction, prefix: string, request: ReadonlyArray<ViewItem> = []): ReadonlyArray<ViewItem> => [
  { ref: `/actions/${i}/action`, label: label(`${prefix}Action`), style: "code" },
  ...(action.operation === undefined
    ? []
    : [{ ref: `/actions/${i}/operation`, label: label(`${prefix}Operation`), style: "code" } satisfies ViewItem]),
  ...request,
  { ref: `/actions/${i}/mode`, label: label(`${prefix}Mode`), style: "code" },
  ...targetKeys.flatMap((key): ReadonlyArray<ViewItem> => {
    const value = action.targets[key]
    if (value === undefined) return []
    return [
      {
        ref: `/actions/${i}/targets/${pointerToken(key)}`,
        label: label(`${prefix}${targetLabels[key]}`),
        style: typeof value === "number" ? "plain" : "code",
      },
    ]
  }),
]

const requestItems = (intent: Intent): ReadonlyArray<ViewItem> => [
  { ref: "/agentId", label: "Machine name", style: "code" },
  ...(intent.version === 3 ? [{ ref: "/request/sentUrl", label: "URL as sent", style: "code" } satisfies ViewItem] : []),
  { ref: "/request/url", label: "URL scro classified", style: "code" },
  requestBodyItem(intent.request),
  { ref: "/request/bodyTruncated", label: "Body cut at 1 MiB", style: "plain" },
  ...(intent.version === 1
    ? []
    : [
        { ref: "/credential/id", label: "GitHub token", style: "code" } satisfies ViewItem,
        ...(intent.credential.owner === undefined
          ? []
          : [{ ref: "/credential/owner", label: "Token owner", style: "code" } satisfies ViewItem]),
      ]),
]

/**
 * Keeps sections within the item bound, in order: what does not fit shows
 * under "Also signed", since the page shows every leaf no item names.
 */
const withinBounds = (sections: ReadonlyArray<ViewSection>): ReadonlyArray<ViewSection> => {
  let budget = renderBounds.items
  const kept: Array<ViewSection> = []
  for (const section of sections.slice(0, renderBounds.sections)) {
    const items = section.items.slice(0, budget)
    budget -= items.length
    if (items.length > 0) kept.push({ title: section.title, items })
  }
  return kept
}

/**
 * The approval's view, in the order of the approval page: what the request
 * does in operation words, the action that needs approval, the method and
 * the GitHub operation, and its targets; the text scro did not check, PR
 * titles and bot text among it; what scro looked up; the other actions; the
 * request.
 */
const approval = (intent: Intent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const others = intent.actions.flatMap((action, i) =>
    i === hero ? [] : actionItems(i, action, `${actionLabel(action)}: `),
  )
  const operation = intent.facts.findIndex((f) => f.key === operationFactKey)
  const secretPayload = intent.facts.findIndex((f) => f.key === secretPayloadFactKey)
  // The first section shows the unshown fields, so the vault page shows them before the tap.
  const request: ReadonlyArray<ViewItem> = [
    { ref: "/request/method", label: "Method", style: "code" },
    ...(operation === -1 ? [] : [{ ref: `/facts/${operation}/value`, label: "GitHub operation", style: "code" } satisfies ViewItem]),
  ]
  return withinBounds([
    ...(heroAction === undefined
      ? []
      : [
          {
            title: approvalTitle(intentOperationWords(intent), actions[heroAction.action].description),
            items: [
              ...unshownItem(intent.facts),
              ...actionItems(hero, heroAction, "", request),
              ...(secretPayload === -1
                ? []
                : [{ ref: `/facts/${secretPayload}/value`, label: "Secret value", style: "plain" } satisfies ViewItem]),
            ],
          },
        ]),
    ...factSources.map((source): ViewSection => ({
      title: factSourceLabels[source],
      items: [
        ...intent.agentText.flatMap((t, i): ReadonlyArray<ViewItem> =>
          agentTextSource(t.key) === source ? [{ ref: `/agentText/${i}/text`, label: label(t.label), style: "agent" }] : [],
        ),
        ...intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> =>
          i === operation || i === secretPayload || f.key === unshownKey || factSource(f.key) !== source
            ? []
            : [{ ref: `/facts/${i}/value`, label: label(f.label), style: f.code ? "code" : "plain" }],
        ),
      ],
    })),
    { title: "Other actions in this request", items: others },
    { title: "Request", items: requestItems(intent) },
  ])
}

/** Each width's tone: the wider, the warmer. A grant that lets sensitive paths through is red too. */
const widthTones: Record<GrantWidth, Tone> = {
  exact: "info",
  anyCommit: "info",
  anyPr: "warning",
  anyWorkflow: "warning",
  anyRef: "warning",
  wholeRepo: "danger",
}

/** What an exclusion target of a grant scope reads as, beside its `false`. */
const exclusionLabels: Record<ExclusionKey, string> = {
  forced: "Covers force pushes",
  sensitive: "Covers changes to sensitive paths",
  fork: "Covers PRs from forks",
  tagRun: "Covers reruns of runs on a tag",
}

const widthOfKey = (key: string): GrantWidth | undefined => {
  const width = key.endsWith("AndSensitive") ? key.slice(0, -"AndSensitive".length) : key
  return GrantWidth.literals.find((w) => w === width)
}

export const githubPresenter: GatePresenter<GithubGateTypes> = {
  approval,
  // The key is `grantChoiceKey`'s: a width, and whether the person lets sensitive paths through.
  grant: (_intent, key, scope) => {
    const width = widthOfKey(key)
    const letsSensitive = key.endsWith("AndSensitive")
    const reach = grantReach(scope)
    const still = grantStillAsks(scope)
    const included = letsSensitive ? `, ${stillAsksWords(scope.action, "sensitive")} included` : ""
    const shownLabel = `${reach.charAt(0).toUpperCase()}${reach.slice(1)}${included}${still.length === 0 ? "" : `. Still asks: ${still.join(", ")}`}`
    // A target of the scope, by its name; an exclusion says what the grant does not cover.
    const targets = [...targetKeys, "fork" as const].flatMap((k): ReadonlyArray<ViewItem> => {
      if (!Object.hasOwn(scope.targets, k)) return []
      const value: unknown = Reflect.get(scope.targets, k)
      const name = k === "forced" || k === "sensitive" || k === "fork" || k === "tagRun" ? exclusionLabels[k] : targetLabels[k]
      return [{ ref: `/targets/${pointerToken(k)}`, label: label(name), style: typeof value === "string" ? "code" : "plain" }]
    })
    return {
      label: boundText(shownLabel, renderBounds.label),
      tone: width === undefined || letsSensitive ? "danger" : widthTones[width],
      items: [
        { ref: "/action", label: "Action", style: "code" },
        { ref: "/agentId", label: "Machine name", style: "code" },
        { ref: "/repo", label: "Repository", style: "code" },
        { ref: "/wholeRepo", label: "Any target in the repo", style: "plain" },
        ...(scope.anyCommit === true ? [{ ref: "/anyCommit", label: "Any commit", style: "plain" } satisfies ViewItem] : []),
        ...(scope.anyWorkflow === true ? [{ ref: "/anyWorkflow", label: "Any workflow", style: "plain" } satisfies ViewItem] : []),
        ...(scope.anyRef === true ? [{ ref: "/anyRef", label: "Any branch", style: "plain" } satisfies ViewItem] : []),
        ...(targets.length === 0 ? [{ ref: "/targets", label: "Targets", style: "plain" } satisfies ViewItem] : targets),
        { ref: "/limit/minutes", label: "Minutes", style: "plain" },
        { ref: "/limit/uses", label: "Uses", style: "plain" },
      ],
    }
  },
  policyChange: (baseline, next) => {
    const diff = policyDiff(baseline, next)
    const lines = changeLines(diff)
    const loosening = lines.filter((l) => l.loosens)
    const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
    return {
      summary: {
        loosens: diffLoosens(diff),
        too_large: diff.tooLargeToCompare,
        loosening: texts.slice(0, renderBounds.loosening),
        loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
        tightening_count: lines.length - loosening.length,
      },
      // Too large to compare, the diff names no change: each allow rule the version adds gets the warnings instead.
      loopholes: diff.tooLargeToCompare
        ? addedRules(baseline, next).flatMap((index) => {
            const rule = next.rules[index]
            return rule === undefined ? [] : ruleLoopholes(rule).map(({ loophole }) => ({ change: ruleLine(rule), loophole }))
          })
        : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
      // A GitHub rule's only warnings are its actions' loopholes.
      ruleWarnings: [],
    }
  },
  changes: {
    "branch.unfreeze": [
      {
        title: "Lift a branch freeze",
        items: [
          { ref: "/kind", label: "Change", style: "code" },
          { ref: "/repo", label: "Repository", style: "code" },
          { ref: "/branch", label: "Branch", style: "code" },
          { ref: "/prRepo", label: "Pull request repository", style: "code" },
          { ref: "/pr", label: "Pull request", style: "plain" },
          { ref: "/frozenAt", label: "Frozen at", style: "time" },
        ],
      },
    ],
  },
}
