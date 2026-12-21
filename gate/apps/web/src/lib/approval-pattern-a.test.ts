import { assert, describe, it } from "vitest"
import type { ApprovalOptions } from "./approval-api"
import { buildDofSwitches, isPairedDeleteWidth, policyEligibility, widthCapOf } from "./approval-dof"
import { hasCustomDuration, parseDurationInput, timeRowPresets } from "./duration"

describe("duration helpers", () => {
  it("applies the unified cap-visibility rule (drop custom input when cap equals largest quick preset)", () => {
    assert.isFalse(hasCustomDuration(15))
    assert.isFalse(hasCustomDuration(60))
    assert.isTrue(hasCustomDuration(90))
    assert.isTrue(hasCustomDuration(1440))
    assert.deepStrictEqual(timeRowPresets(60), [15, 60, 240, 1440])
    assert.deepStrictEqual(timeRowPresets(90), [15, 60, 90, 240, 1440])
  })

  it("parses unit strings, clock end times, and refuses over-cap inputs", () => {
    const now = new Date(2026, 11, 20, 17, 0).getTime()
    assert.deepStrictEqual(parseDurationInput("90m", 1440, { now }), { _tag: "Minutes", minutes: 90, kind: "duration" })
    assert.deepStrictEqual(parseDurationInput("2h30m", 1440, { now }), { _tag: "Minutes", minutes: 150, kind: "duration" })
    assert.deepStrictEqual(parseDurationInput("18:40", 1440, { now }), { _tag: "Minutes", minutes: 100, kind: "clock" })
    const overClock = parseDurationInput("16:00", 120, { now })
    assert.strictEqual(overClock._tag, "Refused")
    if (overClock._tag === "Refused") assert.include(overClock.error, "at most 2 h")
    const overUnit = parseDurationInput("2h", 60, { now })
    assert.deepStrictEqual(overUnit, { _tag: "Refused", error: "At most 1 h." })
    assert.deepStrictEqual(parseDurationInput("18:40", 1440, { now, allowClock: false })._tag, "Refused")
  })
})

describe("Pattern A DoF switch factoring", () => {
  const rerunOptions: ApprovalOptions = {
    once: "This request only",
    forAWhile: {
      label: "Requests like this",
      widths: [
        { key: "exact", chip: "This workflow on #14887", reach: "rerun CI Review started by pull_request_review on #14887 of acme/web", stillAsks: ["reruns of runs on a tag"], cap: { minutes: 60, uses: 20 }, letThrough: null },
        { key: "anyWorkflow", chip: "Any workflow on #14887", reach: "rerun any workflow on #14887 of acme/web", stillAsks: ["reruns of runs on a tag"], cap: { minutes: 1440, uses: 20 }, letThrough: null },
        { key: "anyRef", chip: "This workflow on any branch", reach: "rerun CI Review started by pull_request_review on any branch of acme/web", stillAsks: ["reruns of runs on a tag"], cap: { minutes: 60, uses: 20 }, letThrough: null },
        { key: "wholeRepo", chip: "Any rerun", reach: "rerun any workflow in acme/web", stillAsks: ["reruns of runs on a tag"], cap: { minutes: 60, uses: 20 }, letThrough: null },
      ],
      durations: [60, 15],
      uses: 20,
      usesNoun: "uses",
      capReason: "Reruns can repeat side-effecting workflows.",
      preselected: null,
    },
    stopAsking: {
      label: "Requests like this, from now on",
      reaches: [
        {
          reach: "repo",
          chip: "acme/web",
          sentence: "Changes your policy: every agent may rerun CI Review on any branch.",
          highImpact: true,
          machines: [
            { reach: "thisMachine", chip: "Only laptop", sentence: "Only laptop." },
            { reach: "everyMachine", chip: "Every machine", sentence: "Every machine." },
          ],
        },
      ],
    },
  }

  it("factors workflow.rerun into two orthogonal switches and resolves per-width caps", () => {
    const forAWhile = rerunOptions.forAWhile
    if (forAWhile === null) return assert.fail("expected forAWhile")
    const switches = buildDofSwitches(forAWhile, "exact")
    assert.strictEqual(switches.length, 2)
    assert.strictEqual(switches[0]?.label, "Workflow")
    assert.strictEqual(switches[0]?.tone, "a")
    assert.strictEqual(switches[0]?.options[0]?.label, "CI Review")
    assert.strictEqual(switches[0]?.options[1]?.widthKey, "anyWorkflow")
    assert.strictEqual(switches[1]?.label, "Target")
    assert.strictEqual(switches[1]?.tone, "b")
    assert.strictEqual(switches[1]?.options[0]?.label, "#14887")
    assert.strictEqual(switches[1]?.options[1]?.widthKey, "anyRef")

    const anyWf = forAWhile.widths.find((w) => w.key === "anyWorkflow")
    const exact = forAWhile.widths.find((w) => w.key === "exact")
    assert.deepStrictEqual(widthCapOf(forAWhile, anyWf), { minutes: 1440, uses: 20 })
    assert.deepStrictEqual(widthCapOf(forAWhile, exact), { minutes: 60, uses: 20 })
  })

  it("enables From now on only for policy-representable rerun combinations", () => {
    const onExact = policyEligibility(rerunOptions, "exact")
    assert.isFalse(onExact.eligible)
    if (!onExact.eligible) assert.strictEqual(onExact.switchToKey, "anyRef")
    assert.isFalse(policyEligibility(rerunOptions, "anyWorkflow").eligible)
    assert.isFalse(policyEligibility(rerunOptions, "wholeRepo").eligible)
    assert.isTrue(policyEligibility(rerunOptions, "anyRef").eligible)
  })

  it("keeps locked sibling on default-branch pushes and renders 0 switches on single-width non-push actions", () => {
    const pushForAWhile: NonNullable<ApprovalOptions["forAWhile"]> = {
      label: "Pushes to main",
      widths: [{ key: "anyCommit", chip: "Any commit", reach: "push to main of acme/web", stillAsks: [], letThrough: null }],
      durations: [240, 15, 60, 1440],
      uses: 250,
      usesNoun: "pushes",
      preselected: null,
    }
    const pushSwitches = buildDofSwitches(pushForAWhile, "anyCommit")
    assert.strictEqual(pushSwitches.length, 1)
    assert.isDefined(pushSwitches[0]?.options[1]?.lockedReason)

    const deployForAWhile: NonNullable<ApprovalOptions["forAWhile"]> = {
      label: "Requests like this",
      widths: [{ key: "worker", chip: "Worker api", reach: "deploy Worker api", stillAsks: [], letThrough: null }],
      durations: [15],
      uses: 5,
      usesNoun: "uses",
      preselected: null,
    }
    assert.strictEqual(buildDofSwitches(deployForAWhile, "worker").length, 0)
  })

  it("detects Hetzner namePrefix paired-delete widths and respects per-width durations/uses", () => {
    const hzWidth = {
      key: "namePrefix",
      chip: "Prefix (bltest-*)",
      reach: "create Hetzner servers matching bltest-* (cx23, fsn1) and delete only servers this grant created",
      stillAsks: [],
      durations: [240, 15, 60, 480, 1440],
      uses: 100,
      tone: "warning" as const,
      prefixDefault: "bltest-",
      serverName: "bltest-7f3a",
      pinnedDetails: "cx23, fsn1",
      letThrough: null,
    }
    const forAWhile: NonNullable<ApprovalOptions["forAWhile"]> = {
      label: "Create servers",
      widths: [
        { key: "exact", chip: "Exact (bltest-7f3a)", reach: "send this exact create of Hetzner server bltest-7f3a again", stillAsks: [], durations: [60, 15], uses: 20, letThrough: null },
        hzWidth,
      ],
      durations: [60, 15],
      uses: 20,
      usesNoun: "uses",
      preselected: null,
    }
    assert.isTrue(isPairedDeleteWidth(hzWidth))
    assert.isFalse(isPairedDeleteWidth(forAWhile.widths[0]))
    assert.deepStrictEqual(widthCapOf(forAWhile, hzWidth), { minutes: 1440, uses: 100 })
    assert.deepStrictEqual(widthCapOf(forAWhile, forAWhile.widths[0]), { minutes: 60, uses: 20 })
    const switches = buildDofSwitches(forAWhile, "namePrefix")
    assert.strictEqual(switches.length, 1)
    assert.strictEqual(switches[0]?.label, "Server")
  })
})
