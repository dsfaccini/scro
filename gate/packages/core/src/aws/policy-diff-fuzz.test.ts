/**
 * A fuzz of the AWS effective diff against concrete calls
 * (`docs/reviews/spar-18-c92-confirmation.md` §1). Each pair is a random
 * policy and one change to it: a rule removed, a rule added or a mode changed.
 * A miss is a call that loosens while the diff shows no loosening for its
 * action, or no cell becoming allow when the call becomes allow, or while an
 * agent may still propose the change.
 *
 * It runs a fixed seed in `bun run check`. To run it longer by hand, from `gate/`:
 *   SEED=5 FUZZ=4000 bunx vitest run packages/core/src/aws/policy-diff-fuzz.test.ts
 * SEED picks the seed and FUZZ the number of pairs for each fuzz.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import type { Mode } from "../mode"
import { evaluateActionWorkWith } from "../policy"
import type { AwsActionName } from "./actions"
import { classifyAwsCall } from "./classify"
import { type AwsCallAction, awsCallActions, awsDefaultPolicy, awsFactsRules, type AwsPolicy, type AwsRule, type AwsRuleFacts, evaluateAws } from "./policy"
import { awsAgentProposalIssue, diffAwsModes } from "./policy-diff"
import type { ReadableCall } from "./read"
import { captured, withBody } from "./read/test-call"

// Core compiles without Node's types; vitest runs it under Node.
declare const process: { readonly env: Readonly<Record<string, string | undefined>> }

const seed = Number(process.env["SEED"] ?? 17)
const pairs = Number(process.env["FUZZ"] ?? 1000)

const account = "123456789012"
const policy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }
const actionsOf = (c: ReadableCall): ReadonlyArray<AwsCallAction> =>
  Result.match(classifyAwsCall(c, { credentialAccount: account }), {
    onFailure: (u) => {
      throw new Error(`Unclassified ${u.code}`)
    },
    onSuccess: (r) => awsCallActions(r, account),
  })
const withRules = (rules: ReadonlyArray<AwsRule>): AwsPolicy => ({ ...policy, rules: [...policy.rules, ...rules] })
const modes: ReadonlyArray<Mode> = ["allow", "ask", "deny"]
const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

/**
 * Mulberry32, so a seed replays the same pairs. `rand` reads the high bits:
 * the low bits of a power-of-two generator repeat with a short period and
 * leave most rule combinations unreachable.
 */
const generator = (start: number) => {
  let state = start >>> 0
  const rand = (n: number) => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = Math.imul(state ^ (state >>> 15), state | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * n)
  }
  const pick = <A>(xs: ReadonlyArray<A>): A => {
    const x = xs[rand(xs.length)]
    if (x === undefined) throw new Error("pick from an empty list")
    return x
  }
  return { rand, pick }
}
type Generator = ReturnType<typeof generator>

const changeOnce = (g: Generator, rules: ReadonlyArray<AwsRule>, draw: () => AwsRule): ReadonlyArray<AwsRule> => {
  const i = g.rand(Math.max(rules.length, 1))
  switch (g.rand(3)) {
    case 0:
      return rules.filter((_, j) => j !== i)
    case 1:
      return [...rules, draw()]
    default:
      return rules.map((r, j) => (j === i ? { ...r, mode: g.pick(modes) } : r))
  }
}

interface Miss {
  readonly before: ReadonlyArray<AwsRule>
  readonly after: ReadonlyArray<AwsRule>
  readonly call: string
  readonly modes: readonly [Mode, Mode]
  readonly why: string
}

type Call = readonly [string, (p: AwsPolicy) => Mode]

/** The misses in one pair, for a high-impact action. */
const missesOf = (before: ReadonlyArray<AwsRule>, after: ReadonlyArray<AwsRule>, calls: ReadonlyArray<Call>, action: AwsActionName): ReadonlyArray<Miss> => {
  const b = withRules(before)
  const a = withRules(after)
  const diff = diffAwsModes(b, a)
  // Too large to compare counts as loosening.
  if (diff === undefined) return []
  const cells = diff.filter((c) => c.action === action)
  const issue = awsAgentProposalIssue(b, a)
  return calls.flatMap(([call, modeOf]): ReadonlyArray<Miss> => {
    const x = modeOf(b)
    const y = modeOf(a)
    const miss = (why: string): ReadonlyArray<Miss> => [{ before, after, call, modes: [x, y], why }]
    if (strictness[y] >= strictness[x]) return []
    if (!cells.some((c) => c.loosens)) return miss("no loosening in the diff")
    if (y !== "allow") return []
    if (!cells.some((c) => c.after === "allow")) return miss("no cell becomes allow")
    if (issue === undefined) return miss("an agent may propose it")
    return []
  })
}

const fuzz = (g: Generator, size: () => number, draw: () => AwsRule, calls: ReadonlyArray<Call>, action: AwsActionName) =>
  Array.from({ length: pairs }).flatMap(() => {
    const before = Array.from({ length: size() }, draw)
    return missesOf(before, changeOnce(g, before, draw), calls, action)
  })

const assertNoMiss = (misses: ReadonlyArray<Miss>) =>
  assert.strictEqual(misses.length, 0, `${misses.length} misses in ${pairs} pairs of seed ${seed}; the first: ${JSON.stringify(misses.slice(0, 3))}`)

describe("the effective diff against concrete calls (spar-18 §1)", () => {
  it("shows every secret read that loosens, by name or full ARN, and refuses an agent's proposal of one that becomes allow", { timeout: 60_000 }, () => {
    const g = generator(seed)
    const arnOf = (name: string) => `arn:aws:secretsmanager:us-east-1:${account}:secret:${name}`
    const names = ["prod/db", "prod/db-AbCdEf", "prod/db-backup", "prod/dbx", "prod/db-A~aaaa", "prod/db-Ab", "other", "prod/db-backup-Xy12Ab", "prod/db-AbCdEf-Zz9988", "prod/db-abcdef"]
    const secrets = ["prod/db", "prod/db-AbCdEf", "prod/db-*", "prod/db-A*", "prod/*", "prod/db-backup", "prod/db-Ab*", "*"]
    const resources = [arnOf("prod/db"), arnOf("prod/db-AbCdEf"), `${arnOf("prod/db-")}*`, `${arnOf("prod/")}*`, arnOf("prod/db-backup"), `${arnOf("prod/db-A")}*`, `${arnOf("prod/db")}*`]
    const draw = (): AwsRule => {
      const mode = g.pick(modes)
      const scope = mode === "allow" ? { account: "*" } : {}
      const shape = g.rand(4)
      if (shape === 0) return { action: "secret.read", ...scope, resource: g.pick(resources), mode }
      if (shape === 1) return { action: "secret.read", ...scope, resource: g.pick(resources), when: { secret: g.pick(secrets) }, mode }
      return { action: "secret.read", ...scope, when: { secret: g.pick(secrets) }, mode }
    }
    const modeOf = (id: string) => (p: AwsPolicy): Mode => {
      const call = withBody(captured("secretsmanager GetSecretValue"), JSON.stringify({ SecretId: id }))
      const decision = evaluateAws(p, { agentId: "laptop", actions: actionsOf(call) }).actions.find((d) => d.action.action === "secret.read")
      if (decision === undefined) throw new Error("GetSecretValue has no secret.read")
      return decision.mode
    }
    const calls = names.flatMap((n): ReadonlyArray<Call> => [
      [`name ${n}`, modeOf(n)],
      [`arn ${n}`, modeOf(arnOf(n))],
    ])
    assertNoMiss(fuzz(g, () => 1 + g.rand(4), draw, calls, "secret.read"))
  })

  it("shows every IAM principal write that loosens, for role ARNs that differ only in case", { timeout: 60_000 }, () => {
    const g = generator(seed)
    const role = (name: string) => `arn:aws:iam::${account}:role/${name}`
    const roles = ["a", "ab", "A~", "AB", "a~", "Ab", "b"]
    const resources = [role("a*"), role("A*"), role("A~"), role("ab"), role("AB"), role("a"), `${role("")}*`]
    const draw = (): AwsRule => {
      const mode = g.pick(modes)
      return { action: "iam.principal_write", ...(mode === "allow" ? { account: "*" } : {}), resource: g.pick(resources), mode }
    }
    const factsOf = (name: string): AwsRuleFacts => ({ account, region: "us-east-1", resource: role(name), names: { role: name }, unknownNames: [], bucketOwner: "none" })
    const calls = roles.map((name): Call => [
      `role ${name}`,
      (p) => evaluateActionWorkWith(awsFactsRules, p, "laptop", { action: "iam.principal_write", unresolved: [], facts: factsOf(name) }).decision.mode,
    ])
    assertNoMiss(fuzz(g, () => 1 + g.rand(3), draw, calls, "iam.principal_write"))
  })
})
