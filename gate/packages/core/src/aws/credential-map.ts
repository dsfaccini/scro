/**
 * What an agent's proposal to give one unmapped AWS credential its account
 * changes (`decisions/aws-initial-map-proposal.md`): the effective reach of
 * the credential's key pair for each machine that holds it, before and after
 * the mapping, and the evidence the person signs with the policy.
 *
 * A mapping changes no rule. It changes what a call with the credential reads
 * as: a target named by name, or no target, moves from an unknown account to
 * the mapped one; a bucket whose expected owner is that account matches the
 * S3 owner rule; and an `ask` can reach the person, since no approval lets an
 * unmapped call through. The reach samples both readings over the cells of
 * every rule, as the effective diff does (`policy-diff.ts`).
 */
import { Result, Schema } from "effect"
import { CredentialStamp } from "../authorize-request"
import { CredentialId } from "../credential"
import type { Mode } from "../mode"
import { actionPatternMatches, evaluateActionWorkWith } from "../policy"
import { renderBounds } from "../render-model"
import { AccountId, type AwsFactsAction, awsFactsRules, awsOtherAction, type AwsPolicy } from "./policy"
import { awsCellText, type AwsDiffDimension, type Cell, type Dimension, dimensions, maxAwsDiffWork, sampleFacts, subjects } from "./policy-diff"

/** What a call gets in the end: `refused` for a policy `deny`, and for an `ask` no approval can answer. */
export const AwsEffectiveMode = Schema.Literals(["allow", "ask", "refused"])
export type AwsEffectiveMode = typeof AwsEffectiveMode.Type

/** One change of reach that `agents` share: every action, or action and cell, that moves from `before` to `after`. */
export const AwsReachChange = Schema.Struct({
  agents: Schema.Array(Schema.NonEmptyString).check(Schema.isMinLength(1)),
  before: AwsEffectiveMode,
  after: AwsEffectiveMode,
  actions: Schema.Array(Schema.NonEmptyString).check(Schema.isMinLength(1)),
})
export type AwsReachChange = typeof AwsReachChange.Type

/**
 * What the gate verified of a proposed mapping, signed with the policy: the
 * account STS gave the key pair sealed as `stamp`, asked in `region`, the
 * machines that hold the credential, and how their reach changes.
 */
export const AwsMappingEvidence = Schema.Struct({
  credential: CredentialId,
  stamp: CredentialStamp,
  account: AccountId,
  region: Schema.NonEmptyString,
  agents: Schema.Array(Schema.NonEmptyString).check(Schema.isMinLength(1)),
  reach: Schema.Array(AwsReachChange),
})
export type AwsMappingEvidence = typeof AwsMappingEvidence.Type

/** The most lines a reach may take, so the vault page shows each one beside its other context lines. */
export const maxReachLines = 20

const tooLarge = "scro could not compare what this mapping changes within its work budget. The person can map the credential on the policy page"

/** How a mapping moves one dimension of a cell: the credential's own account, or the S3 owner rule's reading. */
interface Move {
  readonly before: Cell
  readonly after: Cell
}

const still = (cell: Cell): Move => ({ before: cell, after: cell })

const accountMoves = (dim: Dimension | undefined, account: string): ReadonlyArray<Move> => {
  const unknown: Cell = { label: "(unknown)", value: undefined }
  return [
    { before: unknown, after: { label: account, value: account } },
    ...(dim === undefined ? [] : dim.cells.map(still)),
  ]
}

const owner = (value: "none" | "matches" | "differs", label: string): Cell => ({ label, value })

const ownerMoves: ReadonlyArray<Move> = [
  still(owner("none", "none")),
  { before: owner("differs", "another or unknown account"), after: owner("matches", "the credential's account") },
  still(owner("differs", "another or unknown account")),
]

const effective = (mode: Mode, mapped: boolean): AwsEffectiveMode => (mode === "deny" || (mode === "ask" && !mapped) ? "refused" : mode)

interface CellReach {
  readonly before: AwsEffectiveMode
  readonly after: AwsEffectiveMode
  readonly text: string
}

/** The changes of one action's cells: named by the action alone when every cell moves alike. */
const actionChanges = (action: string, cells: ReadonlyArray<CellReach>): ReadonlyArray<CellReach> => {
  const [first] = cells
  if (first === undefined) return []
  if (cells.every((c) => c.before === first.before && c.after === first.after)) {
    return first.before === first.after ? [] : [{ ...first, text: action }]
  }
  const seen = new Set<string>()
  return cells.flatMap((cell) => {
    if (cell.before === cell.after) return []
    // What an agent gains without asking shows each cell; any other change names the action, for some of its targets.
    const text = cell.after === "allow" ? cell.text : `${action} (some targets)`
    const key = `${cell.before} ${cell.after} ${text}`
    if (seen.has(key)) return []
    seen.add(key)
    return [{ ...cell, text }]
  })
}

/**
 * How giving an unmapped credential `account` changes what each of `agents`
 * reaches with it under `policy`, or why no agent may propose the mapping:
 * the comparison ran past `work`, a `deny` that holds while the account is
 * unknown would no longer hold, or the change takes more lines than the
 * vault page shows.
 */
export const awsMappingReach = (
  policy: AwsPolicy,
  account: string,
  agents: ReadonlyArray<string>,
  work: number = maxAwsDiffWork,
): Result.Result<ReadonlyArray<AwsReachChange>, string> => {
  let left = work
  const groups = new Map<string, { readonly before: AwsEffectiveMode; readonly after: AwsEffectiveMode; readonly agents: Array<string>; readonly actions: ReadonlyArray<string> }>()
  for (const agentId of [...new Set(agents)].sort()) {
    const perMove = new Map<string, { readonly before: AwsEffectiveMode; readonly after: AwsEffectiveMode; readonly actions: Array<string> }>()
    for (const subject of subjects(policy.rules)) {
      const dims = dimensions(policy.rules.filter((r) => actionPatternMatches(awsOtherAction, r.action, subject.action, subject.operation)))
      if (dims === undefined) return Result.fail(tooLarge)
      const accountDim = dims.find((d) => d.kind === "scalar" && d.name === "account")
      const hasOwner = dims.some((d) => d.kind === "owner")
      const rest = dims.filter((d) => d.kind === "scalar" && d.name !== "agent" && d.name !== "account")
      let combos: ReadonlyArray<ReadonlyArray<Cell>> = [[]]
      for (const dim of rest) {
        combos = combos.flatMap((combo) => dim.cells.map((cell) => [...combo, cell]))
        left -= combos.length
        if (left < 0) return Result.fail(tooLarge)
      }
      const sampled: ReadonlyArray<Dimension> = [
        ...rest,
        { kind: "scalar", name: "account", cells: [] },
        ...(hasOwner ? [{ kind: "owner", cells: [] } satisfies Dimension] : []),
      ]
      const cells: Array<CellReach> = []
      for (const combo of combos) {
        for (const accountMove of accountMoves(accountDim, account)) {
          for (const ownerMove of hasOwner ? ownerMoves : [undefined]) {
            const facts = (side: "before" | "after") =>
              sampleFacts(sampled, [...combo, accountMove[side], ...(ownerMove === undefined ? [] : [ownerMove[side]])])?.facts
            const was = facts("before")
            const now = facts("after")
            if (was === undefined || now === undefined) continue
            const action = (f: typeof was): AwsFactsAction => ({
              action: subject.action,
              ...(subject.operation === undefined ? {} : { operation: subject.operation }),
              unresolved: [],
              facts: f,
            })
            const b = evaluateActionWorkWith(awsFactsRules, policy, agentId, action(was))
            const a = evaluateActionWorkWith(awsFactsRules, policy, agentId, action(now))
            left -= b.work + a.work + 1
            if (left < 0) return Result.fail(tooLarge)
            const where: Partial<Record<AwsDiffDimension, string>> = {}
            rest.forEach((dim, i) => {
              const cell = combo[i]
              if (cell !== undefined && dim.kind === "scalar") where[dim.name] = cell.label
            })
            if (accountDim !== undefined) where.account = accountMove.after.label
            if (ownerMove !== undefined) where.bucketOwner = ownerMove.after.label
            const text = awsCellText({ action: subject.label, where })
            if (b.decision.mode === "deny" && a.decision.mode !== "deny") {
              return Result.fail(
                `the policy denies ${agentId} ${text} while the account is unknown, and the mapping would lift that deny. Only the person may do that, on the policy page`,
              )
            }
            cells.push({ before: effective(b.decision.mode, false), after: effective(a.decision.mode, true), text })
          }
        }
      }
      for (const change of actionChanges(subject.label, cells)) {
        const key = `${change.before} ${change.after}`
        const group = perMove.get(key) ?? { before: change.before, after: change.after, actions: [] }
        group.actions.push(change.text)
        perMove.set(key, group)
      }
    }
    for (const move of perMove.values()) {
      const key = JSON.stringify([move.before, move.after, move.actions])
      const group = groups.get(key)
      if (group === undefined) groups.set(key, { ...move, agents: [agentId] })
      else group.agents.push(agentId)
    }
  }
  const order: Readonly<Record<AwsEffectiveMode, number>> = { allow: 0, ask: 1, refused: 2 }
  const reach = [...groups.values()].toSorted((x, y) => order[x.after] - order[y.after])
  const lines = awsMappingLines(agents, reach)
  return lines.length > maxReachLines || lines.some((line) => line.length > renderBounds.text)
    ? Result.fail("this mapping changes more than one page can show. The person can map the credential on the policy page")
    : Result.succeed(reach)
}

const wordsFor = ({ before, after }: AwsReachChange): string => {
  if (after === "allow") return "may do this without asking you"
  if (after === "refused") return "can no longer do"
  return before === "allow" ? "must now ask you first for" : "may ask you to approve"
}

/** A reach in lines the vault page shows whole: each names the machines, what they may now do, and the actions. */
export const awsReachLines = (reach: ReadonlyArray<AwsReachChange>): ReadonlyArray<string> =>
  reach.flatMap((change) => {
    const { agents, actions } = change
    const head = `${agents.join(", ")} ${wordsFor(change)}: `
    const lines: Array<string> = []
    let line = head
    for (const action of actions) {
      const next = line === head ? `${head}${action}` : `${line}, ${action}`
      if (next.length <= renderBounds.text || line === head) {
        line = next
        continue
      }
      lines.push(line)
      line = `${head}${action}`
    }
    return [...lines, line]
  })

/**
 * The reach lines the proposal page and vault page show: `awsReachLines(reach)`,
 * or one no-change line naming `agents` when every action's effective mode stays
 * the same.
 */
export const awsMappingLines = (agents: ReadonlyArray<string>, reach: ReadonlyArray<AwsReachChange>): ReadonlyArray<string> => {
  const lines = awsReachLines(reach)
  if (lines.length > 0) return lines
  const unique = [...new Set(agents)].sort()
  return unique.length === 0 ? [] : [`No change of access for ${unique.join(", ")}.`]
}
