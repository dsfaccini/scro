/**
 * GitHub's proposals (D8): the edits an agent may propose to a GitHub
 * policy, on the generic proposal lifecycle of `../proposal.ts`. A policy
 * change an agent suggests. It takes effect only when
 * a person signs it on the approver device.
 *
 * An agent proposes edits, not a whole policy, so a proposal can be rebased:
 * the same edits applied to a newer policy version. An edit that no longer
 * applies (removing a rule that is gone, adding an owner already listed) is a
 * conflict; a rebase keeps the edits that still apply, and leaves only reject
 * when none does. The person may accept a subset of the edits that apply
 * (`applyEditSubset`); the applied state names it.
 *
 * The lifecycle:
 *
 * ```
 * open ──apply──▶ applied
 *  │ ▲
 *  │ └─rebase─┘
 *  └──reject──▶ rejected
 * ```
 *
 * `base` is the policy version the edits were applied to, `null` for the
 * default policy before the first signed version. `Apply` carries the version
 * in force; a proposal whose base is older fails with `StaleProposal`, so a
 * proposal is never applied over a version its diff did not show.
 */
import { Result, Schema } from "effect"
import { ActionName, ConditionKey } from "./actions"
import { diffCanonicalRules, diffGrantCaps, grantDurationsUnchanged, sameCanonical } from "../lower-policy"
import {
  type ApplicableEditsOf,
  applicableEditsWith,
  applyEditSubsetWith,
  EditConflict,
} from "../proposal"
import { Owner } from "./classified-action"
import { CredentialId } from "./credentials"
import { canonicalJson } from "../intent"
import { Glob } from "../pattern"
import {
  agentWordCommands,
  ChatopsCommand,
  chatopsKey,
  ChatopsMatch,
  chatopsMatchOf,
  chatopsWordReposOf,
  defaultBranchToken,
  GrantCapOverride,
  gateLabelToken,
  botAuthorToken,
  selfAuthorToken,
  Policy,
  Rule,
} from "./policy"

export {
  EditConflict,
  maxRejectReasonLength,
  nextVersion,
  ProposalApplied,
  ProposalEvent,
  ProposalOpen,
  ProposalRejected,
  ProposalState,
  ProposalWithdrawn,
  proposalTransition,
  StaleProposal,
} from "../proposal"

export const PolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: Rule }),
  Schema.TaggedStruct("RemoveRule", { rule: Rule }),
  Schema.TaggedStruct("AddOwner", { owner: Owner }),
  Schema.TaggedStruct("RemoveOwner", { owner: Owner }),
  Schema.TaggedStruct("AddGateLabel", { label: Glob }),
  Schema.TaggedStruct("RemoveGateLabel", { label: Glob }),
  Schema.TaggedStruct("AddMergeLabel", { label: Glob }),
  Schema.TaggedStruct("RemoveMergeLabel", { label: Glob }),
  Schema.TaggedStruct("AddChatopsCommand", { chatops: ChatopsCommand }),
  Schema.TaggedStruct("RemoveChatopsCommand", { chatops: ChatopsCommand }),
  /** Changes how a chatops command the policy has matches; it keeps its command and action (C211). */
  Schema.TaggedStruct("SetChatopsMatch", { command: ChatopsCommand.fields.command, match: ChatopsMatch }),
  /** Sets or replaces the grant cap override for an action. */
  Schema.TaggedStruct("SetGrantCap", { override: GrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: ActionName }),
  /** Sets the GitHub read credential for gate lookups and unrouted reads. */
  Schema.TaggedStruct("SetReadCredential", { credential: CredentialId }),
])
export type PolicyEdit = typeof PolicyEdit.Type

/** One edit kind: what it does, and an edit of that kind as an agent writes it. */
export const EditGuide = Schema.Struct({ kind: Schema.String, summary: Schema.String, example: PolicyEdit })
export type EditGuide = typeof EditGuide.Type

/**
 * One example of each edit kind, the way an agent writes it in a proposal.
 * The agent skill, `scro propose --help`, `scro actions --json` and the
 * MCP tool show these; a test checks that each one decodes.
 */
export const editGuide: ReadonlyArray<EditGuide> = [
  {
    kind: "AddRule",
    summary:
      "add a rule: action is an action name, `pr.*` or `*`; repo is `*`, `owner/*`, `owner/prefix*` or `owner/name`; when holds optional conditions, the ones scro policy actions --json lists for the action; an exclusion (forced, sensitive, fork, tagRun) takes false to keep that case out, and asks when scro cannot read the fact; mode is allow, ask or deny (an allow of a highImpact action or ask label must be proposed alone and requires red confirmation)",
    example: {
      _tag: "AddRule",
      rule: { action: "pr.merge", repo: "acme/web", when: { base: defaultBranchToken }, mode: "ask" },
    },
  },
  {
    kind: "RemoveRule",
    summary: "remove a rule, written exactly as scro policy show --json prints it",
    example: { _tag: "RemoveRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
  },
  {
    kind: "AddOwner",
    summary: "list a GitHub user or org, lower-case; writes in owners the policy does not list ask",
    example: { _tag: "AddOwner", owner: "acme-labs" },
  },
  { kind: "RemoveOwner", summary: "unlist an owner", example: { _tag: "RemoveOwner", owner: "old-org" } },
  {
    kind: "AddGateLabel",
    summary: "a label pattern whose add or remove asks: `*`, `prefix*` or an exact name",
    example: { _tag: "AddGateLabel", label: "deploy-*" },
  },
  {
    kind: "RemoveGateLabel",
    summary: "drop an ask label; high-impact, so propose it on its own (one edit per proposal) for red confirmation",
    example: { _tag: "RemoveGateLabel", label: "safe-to-test" },
  },
  {
    kind: "AddMergeLabel",
    summary:
      "a gate label a merge bot merges a PR on, besides automerge, auto-merge, ready-to-merge, approved and lgtm: adding it freezes the PR's head branch",
    example: { _tag: "AddMergeLabel", label: "ship-it" },
  },
  {
    kind: "RemoveMergeLabel",
    summary: "drop a merge label the policy added; high-impact, so propose it on its own (one edit per proposal) for red confirmation",
    example: { _tag: "RemoveMergeLabel", label: "merge-when-green" },
  },
  {
    kind: "AddChatopsCommand",
    summary:
      'comment text that makes a bot act; a comment containing it is also classified as the action. Optional match: "anywhere", the default, or "word", which matches only where no letter, digit, -, _ or / touches the command',
    example: { _tag: "AddChatopsCommand", chatops: { command: "/ship", action: "pr.merge" } },
  },
  {
    kind: "RemoveChatopsCommand",
    summary:
      "drop a chatops command, command, action and match exactly as the policy has them; high-impact, so propose it on its own (one edit per proposal) for red confirmation",
    example: { _tag: "RemoveChatopsCommand", chatops: { command: "/lgtm", action: "review.approve" } },
  },
  {
    kind: "SetChatopsMatch",
    summary:
      `change how a chatops command the policy has matches: "anywhere" or "word"; switching ${agentWordCommands.join(", ")} to "word" is a plain loosening, while switching any other command to "word" is high-impact (propose it on its own for red confirmation) since a workflow may test it with contains(), which also fires inside a longer word`,
    example: { _tag: "SetChatopsMatch", command: "/gemini", match: "word" },
  },
  {
    kind: "SetGrantCap",
    summary:
      'set the longest grant the person may give for an action: {"minutes", "uses"} within its builtInGrantCap, or "none" for no grants',
    example: { _tag: "SetGrantCap", override: { action: "pr.merge", cap: { minutes: 15, uses: 1 } } },
  },
  {
    kind: "RemoveGrantCap",
    summary: "drop an action's cap override, back to its built-in cap",
    example: { _tag: "RemoveGrantCap", action: "pr.merge" },
  },
  {
    kind: "SetReadCredential",
    summary:
      "set the GitHub read credential used for gate lookups and unrouted reads; must name a stored GitHub credential id in the vault (scro whoami lists your token's credentials)",
    example: { _tag: "SetReadCredential", credential: "github-a1b2c3d4" },
  },
]

/** A condition value that is not a pattern: the conditions that take it and what it matches. */
export const ConditionToken = Schema.Struct({
  token: Schema.String,
  conditions: Schema.Array(ConditionKey),
  meaning: Schema.String,
})
export type ConditionToken = typeof ConditionToken.Type

export const conditionTokens: ReadonlyArray<ConditionToken> = [
  { token: defaultBranchToken, conditions: ["base", "branch", "ref"], meaning: "the repo's default branch" },
  { token: gateLabelToken, conditions: ["label"], meaning: "any of the policy's gate labels" },
  { token: botAuthorToken, conditions: ["author"], meaning: "any GitHub App's account, name[bot]" },
  { token: selfAuthorToken, conditions: ["author"], meaning: "the vaulted GitHub account" },
]

/** What an agent proposes: 1 to 50 edits, applied in order. */
export const ProposalChange = Schema.Array(PolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))
export type ProposalChange = typeof ProposalChange.Type

const canonicalTexts = new WeakMap<object, string | null>()

/** An object's canonical JSON, computed once per object: a proposal compares each edit with every rule. */
const canonicalText = (value: object): string | null => {
  const known = canonicalTexts.get(value)
  if (known !== undefined) return known
  const text = canonicalJson(value)
  const result = Result.isSuccess(text) ? text.success : null
  canonicalTexts.set(value, result)
  return result
}

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalText(a)
  return x !== null && x === canonicalText(b)
}

const sameWordRepos = (a: Pick<ChatopsCommand, "wordRepos">, b: Pick<ChatopsCommand, "wordRepos">): boolean => {
  const x = [...chatopsWordReposOf(a)].sort()
  const y = [...chatopsWordReposOf(b)].sort()
  return x.length === y.length && x.every((repo, i) => repo === y[i])
}

interface Draft {
  rules: Array<Rule>
  gateLabels: Array<string>
  mergeLabels: Array<string>
  owners: Array<string>
  grantCaps: Array<GrantCapOverride>
  chatops: Array<ChatopsCommand>
  readCredential: CredentialId | undefined
}

/** Applies one edit in place, or returns why it does not apply. */
const applyEdit = (draft: Draft, edit: PolicyEdit): string | undefined => {
  const add = <A>(list: Array<A>, item: A, same: (a: A) => boolean, what: string) => {
    if (list.some(same)) return `${what} is already in the policy`
    list.push(item)
    return undefined
  }
  const remove = <A>(list: Array<A>, same: (a: A) => boolean, what: string) => {
    const index = list.findIndex(same)
    if (index < 0) return `${what} is not in the policy`
    list.splice(index, 1)
    return undefined
  }
  switch (edit._tag) {
    case "AddRule":
      return add(draft.rules, edit.rule, (r) => sameJson(r, edit.rule), "the rule")
    case "RemoveRule":
      return remove(draft.rules, (r) => sameJson(r, edit.rule), "the rule")
    case "AddOwner":
      return add(draft.owners, edit.owner, (o) => o === edit.owner, `owner ${edit.owner}`)
    case "RemoveOwner":
      return remove(draft.owners, (o) => o === edit.owner, `owner ${edit.owner}`)
    case "AddGateLabel":
      return add(draft.gateLabels, edit.label, (l) => l === edit.label, `gate label ${edit.label}`)
    case "RemoveGateLabel":
      return remove(draft.gateLabels, (l) => l === edit.label, `gate label ${edit.label}`)
    case "AddMergeLabel":
      return add(draft.mergeLabels, edit.label, (l) => l === edit.label, `merge label ${edit.label}`)
    case "RemoveMergeLabel":
      return remove(draft.mergeLabels, (l) => l === edit.label, `merge label ${edit.label}`)
    case "AddChatopsCommand": {
      const command = chatopsKey(edit.chatops.command)
      const same = (c: ChatopsCommand) => chatopsKey(c.command) === command
      const index = draft.chatops.findIndex(same)
      const known = draft.chatops[index]
      // A `word` or repo-scoped command added again to match anywhere, as chatops discovery
      // offers it, matches anywhere in place and keeps its action, so the edit only tightens (C187).
      if (
        known !== undefined &&
        (chatopsMatchOf(known) === "word" || chatopsWordReposOf(known).length > 0) &&
        chatopsMatchOf(edit.chatops) === "anywhere" &&
        chatopsWordReposOf(edit.chatops).length === 0
      ) {
        draft.chatops[index] = { command: known.command, action: known.action }
        return undefined
      }
      return add(draft.chatops, edit.chatops, same, `chatops command ${command}`)
    }
    case "RemoveChatopsCommand": {
      const { command, action } = edit.chatops
      const match = chatopsMatchOf(edit.chatops)
      return remove(
        draft.chatops,
        (c) => c.command === command && c.action === action && chatopsMatchOf(c) === match && sameWordRepos(c, edit.chatops),
        `chatops command ${command}`,
      )
    }
    case "SetChatopsMatch": {
      const command = chatopsKey(edit.command)
      const index = draft.chatops.findIndex((c) => chatopsKey(c.command) === command)
      const known = draft.chatops[index]
      if (known === undefined) return `chatops command ${command} is not in the policy`
      if (chatopsMatchOf(known) === edit.match) return `chatops command ${command} already matches ${edit.match}`
      const wordRepos = chatopsWordReposOf(known)
      draft.chatops[index] = {
        command: known.command,
        action: known.action,
        ...(edit.match === "word" ? { match: edit.match } : {}),
        ...(wordRepos.length === 0 ? {} : { wordRepos }),
      }
      return undefined
    }
    case "SetGrantCap": {
      const { action } = edit.override
      draft.grantCaps = [...draft.grantCaps.filter((o) => o.action !== action), edit.override]
      return undefined
    }
    case "RemoveGrantCap":
      return remove(draft.grantCaps, (o) => o.action === edit.action, `the grant cap override for ${edit.action}`)
    case "SetReadCredential":
      if (draft.readCredential === edit.credential) return `read credential is already ${edit.credential}`
      draft.readCredential = edit.credential
      return undefined
  }
}

/**
 * The policy `edits` make of `policy`. Fails when an edit does not apply or
 * the result is not a valid policy, for example a rule that loosens a locked
 * action.
 */
export const applyEdits = (
  policy: Policy,
  edits: ReadonlyArray<PolicyEdit>,
): Result.Result<Policy, EditConflict> => {
  const draft: Draft = {
    rules: [...policy.rules],
    gateLabels: [...policy.gateLabels],
    mergeLabels: [...(policy.mergeLabels ?? [])],
    owners: [...policy.owners],
    grantCaps: [...policy.grantCaps],
    chatops: [...policy.chatops],
    readCredential: policy.readCredential,
  }
  for (const [index, edit] of edits.entries()) {
    const message = applyEdit(draft, edit)
    if (message !== undefined) return Result.fail(new EditConflict({ edit: index, message }))
  }
  // Edits never touch owner credential mappings or grant durations; SetReadCredential updates readCredential only.
  const { credentials, grantDurations } = policy
  const { mergeLabels, readCredential, ...lists } = draft
  return Result.mapError(
    Schema.decodeUnknownResult(Policy)({
      ...lists,
      ...(policy.mergeLabels === undefined && mergeLabels.length === 0 ? {} : { mergeLabels }),
      ...(credentials === undefined ? {} : { credentials }),
      ...(grantDurations === undefined ? {} : { grantDurations }),
      ...(readCredential === undefined ? {} : { readCredential }),
    }),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

/**
 * The edits at `chosen` (indexes into `edits`, ascending, each once) applied
 * in order to `policy`. A conflict names the edit by its index in `edits`.
 */
export const applyEditSubset = (
  policy: Policy,
  edits: ReadonlyArray<PolicyEdit>,
  chosen: ReadonlyArray<number>,
): Result.Result<Policy, EditConflict> => applyEditSubsetWith(applyEdits, policy, edits, chosen)

/** What a proposal's edits do to one policy version: the edits that apply in order, and why each other one does not. */
export type ApplicableEdits = ApplicableEditsOf<Policy>

/**
 * Applies each edit in order, skipping each one that does not apply to the
 * policy made so far, as a rebase does. `applied` is empty when none applies.
 */
export const applicableEdits = (policy: Policy, edits: ReadonlyArray<PolicyEdit>): ApplicableEdits =>
  applicableEditsWith(applyEdits, policy, edits)

const diffUniqueStrings = <E>(
  base: ReadonlyArray<string>,
  desired: ReadonlyArray<string>,
  what: string,
  makeRemove: (value: string) => E,
  makeAdd: (value: string) => E,
): Result.Result<ReadonlyArray<E>, string> => {
  const baseSet = new Set(base)
  const desiredSet = new Set<string>()
  for (const item of desired) {
    if (desiredSet.has(item)) {
      return Result.fail(`Duplicate ${what} ${item} in desired policy cannot be represented by proposal edits`)
    }
    desiredSet.add(item)
  }
  const edits: Array<E> = []
  for (const item of base) {
    if (!desiredSet.has(item)) edits.push(makeRemove(item))
  }
  for (const item of desired) {
    if (!baseSet.has(item)) edits.push(makeAdd(item))
  }
  return Result.succeed(edits)
}

/**
 * Lowers a desired GitHub policy against `base` into typed `PolicyEdit`s.
 * Refuses changes that no GitHub proposal edit can represent (such as owner
 * `credentials` mappings or unsetting `readCredential`).
 */
export const lowerGitHubDesiredPolicy = (base: Policy, desired: Policy): Result.Result<ReadonlyArray<PolicyEdit>, string> => {
  if (!sameCanonical(base.credentials ?? [], desired.credentials ?? [])) {
    return Result.fail("GitHub credential map changes (credentials) cannot be represented by policy proposal edits")
  }
  if (base.readCredential !== undefined && desired.readCredential === undefined) {
    return Result.fail("Removing readCredential cannot be represented by policy proposal edits")
  }
  const durations = grantDurationsUnchanged(base, desired)
  if (!sameCanonical(durations.base, durations.desired)) return Result.fail(durations.message)

  const ruleEdits = diffCanonicalRules(base.rules, desired.rules)
  if (Result.isFailure(ruleEdits)) return Result.fail(ruleEdits.failure)

  const ownerEdits = diffUniqueStrings<PolicyEdit>(
    base.owners,
    desired.owners,
    "owner",
    (owner) => ({ _tag: "RemoveOwner", owner }),
    (owner) => ({ _tag: "AddOwner", owner }),
  )
  if (Result.isFailure(ownerEdits)) return Result.fail(ownerEdits.failure)

  const gateLabelEdits = diffUniqueStrings<PolicyEdit>(
    base.gateLabels,
    desired.gateLabels,
    "gate label",
    (label) => ({ _tag: "RemoveGateLabel", label }),
    (label) => ({ _tag: "AddGateLabel", label }),
  )
  if (Result.isFailure(gateLabelEdits)) return Result.fail(gateLabelEdits.failure)

  const mergeLabelEdits = diffUniqueStrings<PolicyEdit>(
    base.mergeLabels ?? [],
    desired.mergeLabels ?? [],
    "merge label",
    (label) => ({ _tag: "RemoveMergeLabel", label }),
    (label) => ({ _tag: "AddMergeLabel", label }),
  )
  if (Result.isFailure(mergeLabelEdits)) return Result.fail(mergeLabelEdits.failure)

  const baseChatops = new Map<string, ChatopsCommand>()
  for (const entry of base.chatops) baseChatops.set(chatopsKey(entry.command), entry)
  const desiredChatops = new Map<string, ChatopsCommand>()
  for (const entry of desired.chatops) {
    const key = chatopsKey(entry.command)
    if (desiredChatops.has(key)) {
      return Result.fail(`Duplicate chatops command ${key} in desired policy cannot be represented by proposal edits`)
    }
    desiredChatops.set(key, entry)
  }

  const chatopsEdits: Array<PolicyEdit> = []
  for (const entry of base.chatops) {
    const key = chatopsKey(entry.command)
    const next = desiredChatops.get(key)
    if (next === undefined) {
      chatopsEdits.push({ _tag: "RemoveChatopsCommand", chatops: entry })
    } else if (!sameWordRepos(entry, next)) {
      return Result.fail(
        `Chatops per-repo whole-word scopes (wordRepos) for ${entry.command} cannot be represented by policy proposal edits; change them on the policy page`,
      )
    } else if (entry.command === next.command && entry.action === next.action) {
      if (chatopsMatchOf(entry) !== chatopsMatchOf(next)) {
        chatopsEdits.push({ _tag: "SetChatopsMatch", command: entry.command, match: chatopsMatchOf(next) })
      }
    } else {
      chatopsEdits.push({ _tag: "RemoveChatopsCommand", chatops: entry })
      chatopsEdits.push({ _tag: "AddChatopsCommand", chatops: next })
    }
  }
  for (const entry of desired.chatops) {
    const key = chatopsKey(entry.command)
    if (!baseChatops.has(key)) {
      if (chatopsWordReposOf(entry).length > 0) {
        return Result.fail(
          `Chatops per-repo whole-word scopes (wordRepos) for ${entry.command} cannot be represented by policy proposal edits; change them on the policy page`,
        )
      }
      chatopsEdits.push({ _tag: "AddChatopsCommand", chatops: entry })
    }
  }

  const capEdits = diffGrantCaps(base.grantCaps, desired.grantCaps)
  if (Result.isFailure(capEdits)) return Result.fail(capEdits.failure)

  const readCredentialEdits: Array<PolicyEdit> =
    desired.readCredential !== undefined && desired.readCredential !== base.readCredential
      ? [{ _tag: "SetReadCredential", credential: desired.readCredential }]
      : []

  const edits: ReadonlyArray<PolicyEdit> = [
    ...ruleEdits.success,
    ...ownerEdits.success,
    ...gateLabelEdits.success,
    ...mergeLabelEdits.success,
    ...chatopsEdits,
    ...capEdits.success,
    ...readCredentialEdits,
  ]
  if (edits.length === 0) {
    return Result.fail("Desired policy makes no changes to the base policy")
  }
  return Result.succeed(edits)
}
