import { isDeepStrictEqual } from "node:util"

const [command, expectedPath, actualPath] = process.argv.slice(2)
if (!expectedPath || (command !== "inputs" && (command !== "check" || !actualPath))) {
  throw new Error("Usage: bun compare.ts inputs EXPECTED | check EXPECTED ACTUAL")
}

interface Fixture {
  anchor: string
  rules: object[]
  actions: object[]
  decisions: Array<[number, { _tag: string }]>
  mode: number
}

const modes = ["allow", "ask", "deny"]
const lines = (await Bun.file(expectedPath).text()).trim().split("\n")
if (!lines[0]) throw new Error("Lean emitted no policy fixtures")
const fixtures: Fixture[] = lines.map((line) => JSON.parse(line))

if (command === "inputs") {
  for (const [index, { rules, actions }] of fixtures.entries()) {
    console.log(JSON.stringify({ index, rules, actions }))
  }
} else {
  if (!actualPath) throw new Error("Missing candidate output path")
  const result = (await Bun.file(actualPath).text()).trim()
  const outputs = result ? result.split("\n") : []
  if (outputs.length !== fixtures.length) {
    throw new Error("Candidate result count differs from Lean fixture count")
  }

  const pending = new Set([
    "narrowerAllow", "incomparable", "tied",
    "allow:Rules", "ask:Rules", "deny:Rules", "ask:NoRule",
    "deny:Locked", "deny:Unresolved", "deny:Indeterminate",
  ])
  for (const [index, fixture] of fixtures.entries()) {
    const line = outputs[index]
    if (line === undefined) throw new Error("Missing candidate result at index " + index)
    let actual: unknown
    try {
      actual = JSON.parse(line)
    } catch {
      throw new Error("Invalid candidate JSON at index " + index)
    }
    const decisions = fixture.decisions.map(([mode, reason]) => [modes[mode], reason])
    const expected = { index, mode: modes[fixture.mode], decisions }
    if (!isDeepStrictEqual(actual, expected)) {
      throw new Error("Candidate disagrees with Lean at index " + index)
    }
    pending.delete(fixture.anchor)
    for (const [mode, reason] of fixture.decisions) {
      pending.delete(modes[mode] + ":" + reason._tag)
    }
  }
  if (pending.size !== 0) {
    throw new Error("Missing policy comparison witnesses: " + [...pending].join(", "))
  }
  console.log("Policy evaluator matched Lean on %d requests", fixtures.length)
}
