/**
 * The approval page's three options for a GitHub request
 * (`docs/design/approval-options.md` §6.1, §6.4): approve only this
 * request, grant requests like it for a while, or stop asking with a policy
 * change. Each is built from the classified action, never from the agent's
 * text. Option 2 lists the vault page's grant offer; option 3 the drafts of
 * `stopAskingDrafts`, which the page shows only when they allow the request.
 */
import { loopholeText } from "@scro/core"
import {
  actions as actionMeta,
  agentProposalIssue,
  botAuthorToken,
  canScopeRuleToAgent,
  type ClassifiedAction,
  defaultBranchToken,
  excludedBy,
  type ExclusionKey,
  gateLabelToken,
  grantCapFor,
  type GrantOffer,
  type GrantScope,
  grantScopeOf,
  type GrantWidth,
  type Intent,
  type IntentAction,
  type Policy,
  type Rule,
  revealInvisible,
  type StopAskingDraft,
  stopAskingDrafts,
  type StopAskingMachineReach,
} from "@scro/core/github"
import type { ApprovalOptions, ForAWhileWidth, StopAskingMachineOption, StopAskingReach } from "../../lib/approval-api"
import { grantReach, grantStillAsks, stillAsksWords } from "../../lib/grant-words"
import { durationsUnder } from "../approvals/gate-options"
import { askedAction, grantChoices, grantOffer } from "./grant-offer"

/** The request's kind, in the plural: `pushes to main`, `merges into main`; `undefined` for an action the options name generically. */
const kindWords = (action: IntentAction): string | undefined => {
  const { branch, base } = action.targets
  switch (action.action) {
    case "git.push":
      return branch === undefined ? "pushes" : `pushes to ${revealInvisible(branch)}`
    case "pr.merge":
      return base === undefined ? "merges" : `merges into ${revealInvisible(base)}`
    case "pr.auto_merge":
      return base === undefined ? "auto-merges" : `auto-merges into ${revealInvisible(base)}`
    default:
      return undefined
  }
}

/** Option 1's label: `This push only` (in-force-now §3.2). */
const onceWords = (action: IntentAction | undefined): string => {
  switch (action?.action) {
    case "git.push":
      return "This push only"
    case "pr.merge":
      return "This merge only"
    default:
      return "This request only"
  }
}

/** The request's kind with a capital: `Pushes to main`, `Requests like this`; the options add how long. */
const kindLabel = (action: IntentAction): string => {
  const kind = kindWords(action)
  return kind === undefined ? "Requests like this" : `${kind.charAt(0).toUpperCase()}${kind.slice(1)}`
}

/** What a grant's uses count: `pushes`, `merges`. */
const usesNoun = (action: string): string =>
  action === "git.push" ? "pushes" : action === "pr.merge" ? "merges" : action === "pr.auto_merge" ? "auto-merges" : "uses"

/** A width in two or three words, for its chip. */
const widthChip = (action: IntentAction, width: GrantWidth): string => {
  switch (width) {
    case "exact":
      // A rerun's exact grant keeps its workflow, event and branch, so it covers every rerun of that workflow there, not one run.
      if (action.action === "workflow.rerun") {
        return action.targets.pr !== undefined ? `This workflow on #${action.targets.pr}` : "This workflow and branch"
      }
      return action.targets.branch !== undefined ? "This branch" : action.targets.pr !== undefined ? "This issue or PR" : "This target"
    case "anyCommit":
      return "Any commit"
    case "anyPr":
      return action.action === "pr.merge" || action.action === "pr.auto_merge" ? "Any PR" : "Any issue or PR"
    case "anyWorkflow":
      return action.targets.pr !== undefined ? `Any workflow on #${action.targets.pr}` : "Any workflow"
    case "anyRef":
      return "This workflow on any branch"
    case "wholeRepo":
      return action.action === "git.push" ? "Any branch" : action.action === "workflow.rerun" ? "Any rerun" : "Anything in the repo"
  }
}

const forAWhile = (policy: Policy, action: IntentAction, offer: GrantOffer): ApprovalOptions["forAWhile"] => {
  const offered = new Set(offer.choices.map((c) => c.width))
  const choices = grantChoices(policy, action).filter((c) => offered.has(c.key))
  const scopeAt = (choice: (typeof choices)[number]) =>
    grantScopeOf({ agentId: "", action, limit: offer.cap, width: choice.width, letThrough: choice.letThrough })
  const loophole = actionMeta[action.action].loophole
  const widths = choices.flatMap((choice): ReadonlyArray<ForAWhileWidth> => {
    const scope = scopeAt(choice)
    if (choice.letThrough.length > 0 || scope === undefined) return []
    const wider = choices.find((c) => c.width === choice.width && c.letThrough.length > 0)
    const widerScope = wider === undefined ? undefined : scopeAt(wider)
    const widthCap = grantCapFor(policy, action.action, choice.width)
    return [
      {
        key: choice.key,
        chip: widthChip(action, choice.width),
        reach: grantReach(scope),
        stillAsks: grantStillAsks(scope),
        ...(widthCap === "none" ? {} : { cap: widthCap }),
        letThrough:
          wider === undefined || widerScope === undefined
            ? null
            : {
                key: wider.key,
                label: `Let ${wider.letThrough.map((key) => stillAsksWords(action.action, key)).join(" and ")} through too`,
                stillAsks: grantStillAsks(widerScope),
                warning: loophole === undefined ? "Sensitive paths change what runs in CI and what gets built." : loopholeText(loophole),
              },
      },
    ]
  })
  if (widths.length === 0) return null
  const capReason = actionMeta[action.action].capReason
  return {
    label: kindLabel(action),
    widths,
    durations: durationsUnder(offer.cap.minutes),
    uses: offer.cap.uses,
    usesNoun: usesNoun(action.action),
    ...(capReason === undefined ? {} : { capReason }),
    ...(offer.group === undefined ? {} : { group: offer.group }),
    preselected: null,
  }
}

/** What a "Stop asking" rule lets every agent do, after "may": `push to the default branch of acme/web`. */
const ruleReach = (rule: Rule): string => {
  const where = rule.repo.endsWith("/*") ? `every ${rule.repo.slice(0, -2)} repo` : rule.repo
  const token = (value: string) =>
    value === defaultBranchToken
      ? "the default branch"
      : value === botAuthorToken
        ? "any bot"
        : value === gateLabelToken
          ? "an ask label"
          : revealInvisible(value)
  const ref = (value: string | undefined) => (value === undefined ? "any branch" : token(value))
  switch (rule.action) {
    case "git.push":
      return `push to ${ref(rule.when?.branch)} of ${where}`
    case "pr.merge":
      return `merge PRs into ${ref(rule.when?.base)} of ${where}`
    case "pr.auto_merge":
      return `turn on auto-merge for PRs into ${ref(rule.when?.base)} of ${where}`
    case "pr.retarget":
      return `retarget PRs onto ${ref(rule.when?.base)} of ${where}`
    case "review.approve":
      return `approve PRs into ${ref(rule.when?.base)} of ${where}`
    case "review.dismiss":
      return `dismiss reviews${rule.when?.author === undefined ? "" : ` by ${token(rule.when.author)}`} in ${where}`
    case "tag.push":
      return `push ${rule.when?.tag === undefined ? "any tag" : `tag ${revealInvisible(rule.when.tag)}`} to ${where}`
    case "tag.delete":
      return `delete ${rule.when?.tag === undefined ? "any tag" : `tag ${revealInvisible(rule.when.tag)}`} in ${where}`
    case "label.manage":
      return `create, edit or delete ${rule.when?.label === undefined ? "any label" : `label ${token(rule.when.label)}`} in ${where}`
    case "workflow.rerun": {
      // The workflow and the event the rule names; a rerun has no branch condition, so it reaches every branch.
      const { workflow, event } = rule.when ?? {}
      const runs = workflow === undefined ? "any workflow's runs" : `runs of ${revealInvisible(workflow)}`
      return `rerun ${runs}${event === undefined ? "" : ` started by ${revealInvisible(event)}`}, on any branch of ${where}`
    }
    default: {
      const kept = Object.entries(rule.when ?? {}).flatMap(([key, value]) => (typeof value === "string" ? [`${key} ${token(value)}`] : []))
      return `do ${revealInvisible(rule.action)} on ${where}${kept.length === 0 ? "" : ` with ${kept.join(" and ")} only`}`
    }
  }
}

const reachOf = (policy: Policy, draft: StopAskingDraft, owner: string, agentId: string): StopAskingReach => {
  const highImpact = agentProposalIssue(policy, draft.policy)?._tag === "HighImpact"
  if (draft.reach === "listOwner") {
    return {
      reach: draft.reach,
      chip: `list ${owner}`,
      sentence: `List ${owner} as your owner: every agent may then write there as on your other owners, pushes included.`,
      highImpact,
    }
  }
  if (draft.reach === "outsideOwners") {
    return {
      reach: draft.reach,
      chip: "outside your owners",
      sentence:
        "Changes your policy: every agent may push to a repo outside your owners, never forced, until you change it back. A push to its default branch or release/* still asks.",
      highImpact,
    }
  }
  const rule = draft.rule
  const action = rule?.action ?? ""
  const still = draft.stillAsks.map((key) => stillAsksWords(action, key))
  const reachWords = rule === null ? "do this" : ruleReach(rule)
  const stillText = still.length === 0 ? "" : ` Still asks: ${still.join(", ")}.`
  const shownAgent = revealInvisible(agentId)
  const sentence = `Changes your policy: every agent, not only ${shownAgent}, may ${reachWords} until you change it back.${stillText}`
  const machines: ReadonlyArray<StopAskingMachineOption> = [
    ...(canScopeRuleToAgent(agentId)
      ? [
          {
            reach: "thisMachine" as const,
            chip: `Only ${shownAgent}`,
            sentence: `Changes your policy: only ${shownAgent} may ${reachWords} until you change it back.${stillText}`,
          },
        ]
      : []),
    {
      reach: "everyMachine" as const,
      chip: "Every machine",
      sentence,
    },
  ]
  return {
    reach: draft.reach,
    chip: draft.reach === "owner" ? `all of ${owner}` : (rule?.repo ?? ""),
    sentence,
    highImpact,
    machines,
  }
}

const classified = (action: IntentAction): ClassifiedAction => {
  const { mode: _mode, ...rest } = action
  return { ...rest, unresolved: [] }
}

/** The "Stop asking" drafts for the intent's one ask action, narrowest first. */
export const stopAskingFor = (
  policy: Policy,
  intent: Intent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<StopAskingDraft> => {
  const action = askedAction(intent)
  const credential = "credential" in intent ? intent.credential : undefined
  return action === undefined ? [] : stopAskingDrafts(policy, intent.agentId, classified(action), credential, machine)
}

/**
 * What the intent's one asked request does, after "may", for the Now page
 * (C226): the reach of a grant for exactly it, `push to fix of ada/web`;
 * `null` when it asks about several actions or names no repo.
 */
export const requestReach = (intent: Intent): string | null => {
  const action = askedAction(intent)
  if (action === undefined || action.targets.repo === undefined) return null
  const scope = grantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width: "exact", letThrough: [] })
  return scope === undefined ? null : grantReach(scope)
}

/** The approval page's options for `intent` under `policy`; `null` when it offers neither a grant nor a policy change. */
export const approvalOptions = (policy: Policy, intent: Intent): ApprovalOptions | null => {
  const action = askedAction(intent)
  if (action === undefined) return null
  const offer = grantOffer(policy, intent)
  const grant = offer === null ? null : forAWhile(policy, action, offer)
  const owner = action.targets.repo?.slice(0, action.targets.repo.indexOf("/")) ?? action.targets.owner ?? ""
  const drafts = stopAskingFor(policy, intent)
  const reaches = drafts.map((draft) => reachOf(policy, draft, owner, intent.agentId))
  if (grant === null && reaches.length === 0) return null
  const label = drafts.some((d) => d.reach === "outsideOwners")
    ? "Pushes outside your owners, from now on"
    : drafts.some((d) => d.reach === "listOwner")
      ? `List ${owner} as your owner`
      : `${kindLabel(action)}, from now on`
  const summary =
    reaches.length === 0
      ? undefined
      : reaches.some((r) => r.machines !== undefined)
        ? `Only ${revealInvisible(intent.agentId)} or every machine, until you change it back.`
        : reaches[0]?.sentence
  return {
    once: onceWords(action),
    forAWhile: grant,
    stopAsking: reaches.length === 0 ? null : { label, ...(summary === undefined ? {} : { summary }), reaches },
  }
}

/** Why the request asks although `action`'s exclusion `key` is all that keeps a grant out, in words. */
const exclusionWhy = (intent: Intent, action: ClassifiedAction, key: ExclusionKey): string => {
  const { targets } = action
  switch (key) {
    case "forced":
      return targets.forced === true
        ? `it drops commits from ${revealInvisible(targets.branch ?? "the branch")}`
        : "scro could not tell whether it drops commits"
    case "sensitive": {
      if (targets.sensitive !== true) return "scro could not check every path it changes"
      const [first, ...rest] = intent.facts.find((f) => f.key.endsWith(":sensitive-paths"))?.value.split("\n") ?? []
      return first === undefined ? "it changes a sensitive path" : `it changes ${first}${rest.length === 0 ? "" : " and other sensitive paths"}`
    }
    case "fork":
      return targets.headRepo === undefined ? "scro could not tell whether it comes from a fork" : `its head branch is in the fork ${targets.headRepo}`
    case "tagRun":
      return targets.tagRun === true ? "it reruns a run that ran on a tag" : "scro could not tell whether the run it repeats ran on a tag"
  }
}

/**
 * Why a grant of the agent does not cover the intent's request, when only
 * the grant's exclusions keep it out (in-force-now §3.2): `it changes
 * .github/workflows/ci.yml`; `null` otherwise.
 */
export const notCoveredBy = (scope: GrantScope, intent: Intent): string | null => {
  const asked = askedAction(intent)
  if (asked === undefined) return null
  const { mode: _mode, ...rest } = asked
  const action: ClassifiedAction = { ...rest, unresolved: [] }
  const instanceId = "instanceId" in intent ? intent.instanceId : undefined
  const keys = excludedBy(scope, { agentId: intent.agentId, ...(instanceId === undefined ? {} : { instanceId }), action })
  return keys.length === 0 ? null : keys.map((key) => exclusionWhy(intent, action, key)).join(", and ")
}
