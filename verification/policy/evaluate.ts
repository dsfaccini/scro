import { resolve } from "node:path"
import { pathToFileURL } from "node:url"

const root = process.argv[2]
if (!root) throw new Error("Usage: bun evaluate.ts /path/to/candidate/scro")

const entry = pathToFileURL(resolve(root, "gate/packages/core/src/policy.ts"))
const { evaluateWith } = await import(entry.href)

type Mode = "allow" | "ask" | "deny"
const modes: ReadonlyArray<Mode> = ["allow", "ask", "deny"]

interface FixtureRule {
  scope: number
  condition: number
  mode: number
  matched: "miss" | "hit" | "indeterminate"
  lower: number
  upper: number
}

interface Input {
  index: number
  rules: FixtureRule[]
  actions: Array<{ locked: boolean; unresolved: boolean; missesRules: boolean }>
}

interface Rule extends Omit<FixtureRule, "mode"> {
  action: string
  mode: Mode
}

function modeAt(index: number): Mode {
  const mode = modes[index]
  if (mode === undefined) throw new Error("Invalid mode emitted by Lean")
  return mode
}

type Match =
  | { _tag: "NoMatch" }
  | { _tag: "Indeterminate"; key: "target" }
  | { _tag: "Match"; atLeast: Mode; atMost: Mode }

const vocabulary = {
  actionNames: ["probe.call", "probe.locked"],
  otherAction: "probe.other",
  meta: (name: string) => ({
    description: name,
    defaultMode: "ask",
    grantCap: "none",
    locked: name === "probe.locked",
    conditions: [],
  }),
  scopeRank: (rule: Rule) => rule.scope,
  conditionRanks: (rule: Rule) => [rule.condition],
  matchRule: (_policy: object, rule: Rule, action: { missesRules: boolean }): Match => {
    if (action.missesRules) return { _tag: "NoMatch" }
    switch (rule.matched) {
      case "miss":
        return { _tag: "NoMatch" }
      case "indeterminate":
        return { _tag: "Indeterminate", key: "target" }
      case "hit":
        return { _tag: "Match", atLeast: modeAt(rule.lower), atMost: modeAt(rule.upper) }
    }
  },
}

interface Decision {
  mode: Mode
  actions: Array<{ mode: Mode; because: { _tag: string } }>
}

for (const line of (await Bun.stdin.text()).split("\n")) {
  if (!line.trim()) continue
  const fixture: Input = JSON.parse(line)
  const rules = fixture.rules.map((rule) => ({ ...rule, action: "*", mode: modeAt(rule.mode) }))
  const actions = fixture.actions.map(({ locked, unresolved, missesRules }) => ({
    missesRules,
    action: locked ? "probe.locked" : "probe.call",
    unresolved: unresolved ? ["target"] : [],
  }))
  const actual: Decision = evaluateWith(vocabulary, { rules, grantCaps: [] }, { agentId: "probe", actions })
  console.log(JSON.stringify({
    index: fixture.index,
    mode: actual.mode,
    decisions: actual.actions.map(({ mode, because }) => [mode, because]),
  }))
}
