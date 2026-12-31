import { choice, fact, type Sentence, sentence, sentenceText } from "@scro/core"
import { assert, describe, it } from "vitest"
import { reachedPicks, wrongSelections } from "../../test/approval-picks"
import { type ApprovalPick, pickHolds } from "../ui-flows/approval"
import type { ApprovalOptions, ForAWhileWidth } from "./approval-api"
import { countChoices, customTimePick, type FormDetail, formParts, isPairedDeleteWidth, notOffered, pickParts, pickReach, pickSelected, pickWidth, selectedOf, spokenSelection, stillAsksOf, takesSeveral, timeChoices, whoChoices, widthCapOf } from "./approval-form"
import { endsAbout } from "./duration"

const once: ApprovalPick = { _tag: "Once" }
const width = (key: string, parts: Sentence, extra: Partial<ForAWhileWidth> = {}): ForAWhileWidth => ({ key, chip: key, reach: sentenceText(parts), parts, stillAsks: [], ...extra })
const grants = (widths: ReadonlyArray<ForAWhileWidth>, extra: Partial<NonNullable<ApprovalOptions["forAWhile"]>> = {}): NonNullable<ApprovalOptions["forAWhile"]> => ({
  label: "Requests like this",
  widths,
  durations: [240, 60, 1440],
  uses: 100,
  usesNoun: "uses",
  preselected: null,
  ...extra,
})
const detail = (parts: Sentence | undefined, options: ApprovalOptions | null, extra: Partial<FormDetail> = {}): FormDetail => ({
  agentId: "laptop",
  instanceId: null,
  summary: "the summary",
  view: [{ title: "Merge a pull request", items: [] }],
  options,
  ...(parts === undefined ? {} : { parts }),
  ...extra,
})

/** What the sentence says, then each word's choices as `text`, `*text` for the selected and `text!` for one not offered. */
const words = (d: FormDetail, pick: ApprovalPick) => ({
  says: sentenceText(pickParts(d, pick)),
  choices: Object.fromEntries(
    formParts(d, pick).flatMap((p) => (p.axis === undefined || p.choices.length === 0 ? [] : [[p.axis, p.choices.map((c) => `${c.selected ? "*" : ""}${c.text}${c.pick === null ? "!" : ""}`)]])),
  ),
})
/** The pick that choosing `text` for `axis` leads to. */
const choosing = (d: FormDetail, pick: ApprovalPick, axis: string, text: string) =>
  formParts(d, pick).find((p) => p.axis === axis)?.choices.find((c) => c.text === text)?.pick

const mergeOf = (pr: string) => sentence`merge ${choice("pr", pr)} into ${fact("main")} of ${fact("octo/hello")}`
const merge = detail(mergeOf("pull request 12"), {
  once: "This merge only",
  forAWhile: grants([width("anyPr", mergeOf("any pull request"), { stillAsks: ["PRs from forks"] })]),
  stopAsking: {
    label: "Merges into main, from now on",
    reaches: (["octo/hello", "every octo repo"] as const).map((repo, i) => ({
      reach: i === 0 ? "repo" : "owner",
      chip: repo,
      parts: sentence`merge any pull request into ${fact("main")} of ${choice("repo", repo)}`,
      sentence: `every agent may merge into ${repo}`,
      stillAsks: ["PRs from forks"],
      highImpact: true,
      machines: [
        { reach: "thisMachine", chip: "Only laptop", sentence: "only laptop" },
        { reach: "everyMachine", chip: "Every machine", sentence: "every machine" },
      ],
    })),
  },
})

const rerunOf = (workflow: string, ref: string) => sentence`rerun ${choice("workflow", workflow)} on ${choice("ref", ref)}`
const rerun = detail(rerunOf("ci.yml", "#12"), {
  once: "",
  forAWhile: grants([
    width("exact", rerunOf("ci.yml", "#12"), { cap: { minutes: 1440, uses: 20 } }),
    width("anyWorkflow", rerunOf("any workflow", "#12"), { cap: { minutes: 60, uses: 5 } }),
    width("anyRef", rerunOf("ci.yml", "any branch"), { cap: { minutes: 60, uses: 20 } }),
    width("wholeRepo", rerunOf("any workflow", "any branch"), { cap: { minutes: 60, uses: 20 } }),
  ]),
  stopAsking: { label: "", reaches: [{ reach: "repo", chip: "", sentence: "rerun ci.yml on any branch", highImpact: true }] },
})

const postOf = (place: string) => sentence`post in ${choice("place", place)}`
const slack = detail(postOf("this thread"), {
  once: "",
  forAWhile: grants([width("thread", postOf("this thread")), width("conversation", postOf("#general"))]),
  stopAsking: { label: "", reaches: [{ reach: "conversation", chip: "", parts: postOf("#general"), sentence: "", highImpact: true }] },
})

const sendOf = (to: string) => sentence`send ${choice("recipient", to)}`
const mail = detail(sendOf("ana@example.com"), {
  once: "",
  forAWhile: grants([width("exact", sendOf("ana@example.com"))]),
  stopAsking: null,
  scopeAxes: [{ id: "recipient", label: "Recipient", targetSlot: "recipient", tone: "a", appliesToGrant: true, appliesToStopAsking: true, options: [{ id: "domain", active: false, label: "Anyone at example.com", lockedReason: "example.com is not internal." }] }],
})

const plain = detail(undefined, { once: "", forAWhile: grants([{ key: "all", chip: "All", reach: "do anything in shop", stillAsks: [] }]), stopAsking: null })

const serverOf = (server: string) => sentence`create ${choice("server", server)}`
const prefixed = width("namePrefix", serverOf("servers named bltest-*"), { prefixDefault: "bltest-", serverName: "bltest-7f3a", cap: { minutes: 1440, uses: 5 } })
const hetzner = detail(serverOf("server bltest-7f3a"), { once: "", forAWhile: grants([width("exact", serverOf("server bltest-7f3a")), prefixed]), stopAsking: null })

describe("the sentence of an approval as a form (C-sentence-approval-form)", () => {
  it("offers this pull request or any, and any one picks a time", () => {
    assert.deepStrictEqual(words(merge, once), { says: "merge pull request 12 into main of octo/hello", choices: { pr: ["*pull request 12", "any pull request"] } })
    const wide = choosing(merge, once, "pr", "any pull request")
    assert.deepStrictEqual(wide, { _tag: "ForAWhile", key: "anyPr", minutes: 240 })
    if (wide == null) return
    assert.strictEqual(words(merge, wide).says, "merge any pull request into main of octo/hello")
    // No grant names one pull request, so the way back is a yes for once.
    assert.deepStrictEqual(choosing(merge, wide, "pr", "pull request 12"), once)
    assert.deepStrictEqual(stillAsksOf(merge.options, wide), ["PRs from forks"])
    assert.deepStrictEqual(stillAsksOf(merge.options, once), [])
  })

  it("offers from now on for this machine unless the person picks every machine, and keeps that across repos", () => {
    const always = timeChoices(merge, once).choices.at(-1)
    assert.strictEqual(always?.text, "from now on (changes your policy)")
    assert.deepStrictEqual(always?.pick, { _tag: "StopAsking", reach: "repo", machine: "thisMachine" })
    if (always?.pick == null) return
    assert.deepStrictEqual(words(merge, always.pick).choices, { repo: ["*octo/hello", "every octo repo"] })
    assert.deepStrictEqual(whoChoices(merge, always.pick).choices.map((c) => c.text), ["laptop", "every machine"])
    const everyone: ApprovalPick = { _tag: "StopAsking", reach: "repo", machine: "everyMachine" }
    assert.strictEqual(whoChoices(merge, everyone).text, "every machine")
    assert.deepStrictEqual(choosing(merge, everyone, "repo", "every octo repo"), { _tag: "StopAsking", reach: "owner", machine: "everyMachine" })
  })

  it("C-policy-grant-durations: lists the policy's times and always takes a typed one beside them", () => {
    const at = (grantDurations: ReadonlyArray<number>, durations: ReadonlyArray<number>) =>
      timeChoices(detail(mergeOf("pull request 12"), { once: "", forAWhile: grants([width("exact", mergeOf("pull request 12"))], { durations, grantDurations }), stopAsking: null }), once)
    const short = at([120], [60])
    assert.isTrue(short.custom)
    assert.deepStrictEqual(short.choices.map((c) => [c.text.replace(/,.*/, ""), c.pick !== null]), [
      ["just once", true],
      ["for 1 h", true],
      ["for 2 h (the limit is 1 h)", false],
    ])
    assert.isTrue(at([480, 720], [240]).custom)
    assert.isFalse(at([30], [1]).custom)
  })

  it("leaves out a time and from now on where the gate offers none, and shows a time over the cap as not offered", () => {
    assert.deepStrictEqual(timeChoices(detail(undefined, null), once), { text: "just once", choices: [], custom: false })
    const d = detail(mergeOf("pull request 12"), { once: "", forAWhile: grants([width("exact", mergeOf("pull request 12"))], { durations: [60, 15] }), stopAsking: null })
    const times = timeChoices(d, once)
    assert.isFalse(times.custom)
    assert.deepStrictEqual(times.choices.map((c) => [c.text.replace(/,.*/, ""), c.pick !== null]), [
      ["just once", true],
      ["for 15 min", true],
      ["for 1 h", true],
      ["for 4 h (the limit is 1 h)", false],
      ["for 8 h (the limit is 1 h)", false],
      ["for 24 h (the limit is 1 h)", false],
    ])
    const quarter = detail(mergeOf("pull request 12"), { once: "", forAWhile: grants([width("exact", mergeOf("pull request 12"))], { durations: [15], uses: 5 }), stopAsking: null })
    assert.deepStrictEqual(timeChoices(quarter, once).choices.map((c) => [c.text.replace(/,.*/, ""), c.pick !== null]), [
      ["just once", true],
      ["for 15 min", true],
      ["longer times (the limit is 15 min)", false],
    ])
    const tenMin = detail(mergeOf("pull request 12"), { once: "", forAWhile: grants([width("exact", mergeOf("pull request 12"))], { durations: [10], uses: 5 }), stopAsking: null })
    assert.deepStrictEqual(timeChoices(tenMin, once).choices.map((c) => [c.text.replace(/,.*/, ""), c.pick !== null]), [
      ["just once", true],
      ["for 10 min", true],
      ["longer times (the limit is 10 min)", false],
    ])
    const quarterWithWider = detail(mergeOf("pull request 12"), {
      once: "",
      forAWhile: grants(
        [
          width("exact", mergeOf("pull request 12"), { cap: { minutes: 15, uses: 5 }, durations: [15] }),
          width("namePrefix", mergeOf("any pull request"), { cap: { minutes: 1440, uses: 100 }, durations: [15, 60, 240, 1440], prefixDefault: "bltest-" }),
        ],
        { durations: [15, 60, 240, 1440], uses: 100 },
      ),
      stopAsking: null,
    })
    assert.deepStrictEqual(timeChoices(quarterWithWider, once).choices.map((c) => [c.text.replace(/,.*/, ""), c.pick !== null]), [
      ["just once", true],
      ["for 15 min", true],
      ["longer times (the limit is 15 min; pick bltest-* for up to 24 h)", false],
    ])
    assert.isTrue(timeChoices(merge, once).custom)
  })

  it("lists a typed time with the others", () => {
    const typed: ApprovalPick = { _tag: "ForAWhile", key: "anyPr", minutes: 37 }
    const midday = new Date(2026, 5, 15, 12, 0, 0).getTime()
    assert.strictEqual(
      timeChoices(merge, typed, midday).choices.find((c) => c.selected)?.text,
      `for 37 min, until ${endsAbout(37, midday)}`,
    )
    const crossMidnight = new Date(2026, 11, 26, 23, 30, 0).getTime()
    assert.strictEqual(
      timeChoices(merge, typed, crossMidnight).choices.find((c) => c.selected)?.text,
      `for 37 min, until ${endsAbout(37, crossMidnight)}`,
    )
  })

  it("moves one word at a time across two axes, and clamps the time and the count to the new cap", () => {
    const exact: ApprovalPick = { _tag: "ForAWhile", key: "exact", minutes: 1440, uses: 20 }
    assert.deepStrictEqual(choosing(rerun, exact, "workflow", "any workflow"), { _tag: "ForAWhile", key: "anyWorkflow", minutes: 60, uses: 5 })
    assert.deepStrictEqual(choosing(rerun, { _tag: "ForAWhile", key: "anyRef", minutes: 60 }, "workflow", "any workflow"), { _tag: "ForAWhile", key: "wholeRepo", minutes: 60 })
    // Only a rule for any branch exists, so only that width leads to one while a timed grant is picked.
    const always = (key: string) => timeChoices(rerun, { _tag: "ForAWhile", key, minutes: 60 }).choices.at(-1)
    assert.deepStrictEqual([always("exact")?.text, always("exact")?.pick], ["from now on (a rule covers any branch)", null])
    assert.deepStrictEqual([always("anyWorkflow")?.text, always("anyWorkflow")?.pick], ["from now on (a rule names its workflow)", null])
    assert.deepStrictEqual([always("wholeRepo")?.text, always("wholeRepo")?.pick], ["from now on (a rule names its workflow)", null])
    assert.isNotNull(always("anyRef")?.pick)
    // In Once mode, from now on jumps to the offered rule directly.
    assert.deepStrictEqual(timeChoices(rerun, once).choices.at(-1)?.pick, { _tag: "StopAsking", reach: "repo" })
  })

  it("offers from now on in Once mode for a Slack threaded reply, and never offers a rule for one thread while timed", () => {
    const onceAlways = timeChoices(slack, once).choices.at(-1)
    assert.strictEqual(onceAlways?.text, "from now on (changes your policy)")
    assert.deepStrictEqual(onceAlways?.pick, { _tag: "StopAsking", reach: "conversation" })
    const always = (key: string) => timeChoices(slack, { _tag: "ForAWhile", key, minutes: 60 }).choices.at(-1)
    assert.deepStrictEqual([always("thread")?.text, always("thread")?.pick], ["from now on (a rule cannot name one thread)", null])
    assert.deepStrictEqual(always("conversation")?.pick, { _tag: "StopAsking", reach: "conversation" })
  })

  it("shows a word the gate locks as not offered, with its reason in the details", () => {
    assert.deepStrictEqual(words(mail, once).choices, { recipient: ["*ana@example.com", "Anyone at example.com (not offered)!"] })
    assert.deepStrictEqual(notOffered(mail), [{ text: "Anyone at example.com", reason: "example.com is not internal." }])
  })

  it("says the title where a gate writes no sentence, and offers its grants as whole phrases", () => {
    assert.strictEqual(words(plain, once).says, "merge a pull request")
    const timed = timeChoices(plain, once).choices[1]?.pick
    if (timed == null) return assert.fail("no time")
    assert.strictEqual(words(plain, timed).says, "do anything in shop")
  })

  it("names the server prefix the person typed, as typed", () => {
    const wide = choosing(hetzner, once, "server", "servers named bltest-*")
    assert.deepStrictEqual(wide, { _tag: "ForAWhile", key: "namePrefix", minutes: 240, prefix: "bltest-" })
    assert.strictEqual(words(hetzner, { _tag: "ForAWhile", key: "namePrefix", minutes: 60, prefix: "bl$&-" }).says, "create servers named bl$&-*")
    assert.isTrue(isPairedDeleteWidth(prefixed))
    assert.isFalse(isPairedDeleteWidth(hetzner.options?.forAWhile?.widths[0]))
  })

  it("offers counts up to the cap, including intermediate high-use steps with commas", () => {
    const pick: ApprovalPick = { _tag: "ForAWhile", key: "anyPr", minutes: 60 }
    const counts = countChoices(merge.options, pick)
    assert.strictEqual(counts.count, 100)
    assert.deepStrictEqual(counts.choices.map((c) => c.text), ["1", "5", "10", "20", "50", "100"])
    assert.deepStrictEqual(counts.choices[3]?.pick, { ...pick, uses: 20 })
    assert.deepStrictEqual(countChoices(merge.options, once).choices, [])
    const highUse: ApprovalOptions = {
      once: "",
      forAWhile: grants([width("anyOperation", mergeOf("any pull request"), { cap: { minutes: 480, uses: 50_000 } })]),
      stopAsking: null,
    }
    const highPick: ApprovalPick = { _tag: "ForAWhile", key: "anyOperation", minutes: 60 }
    const highCounts = countChoices(highUse, highPick)
    assert.strictEqual(highCounts.count, 50_000)
    assert.deepStrictEqual(highCounts.choices.map((c) => c.text), ["1", "5", "10", "20", "50", "100", "200", "500", "1,000", "5,000", "10,000", "50,000"])
    assert.deepStrictEqual(highCounts.choices[8]?.pick, { ...highPick, uses: 1000 })
  })

  it("covers this session of a machine, or all of it, and says when a grant covers every instance", () => {
    const timed: ApprovalPick = { _tag: "ForAWhile", key: "anyPr", minutes: 60 }
    if (merge.options === null || merge.options.forAWhile === null) return assert.fail("no options")
    const grouped: ApprovalOptions = { ...merge.options, forAWhile: { ...merge.options.forAWhile, group: { id: "g", label: "this session" } } }
    const [only] = grouped.forAWhile?.widths ?? []
    if (only === undefined) return assert.fail("no width")
    const pick = pickWidth(grouped, only, once)
    assert.deepStrictEqual(pick, { _tag: "ForAWhile", key: "anyPr", minutes: 240, audience: "group" })
    const who = whoChoices({ ...merge, options: grouped }, pick)
    assert.deepStrictEqual(who.choices.map((c) => [c.text, c.selected]), [["laptop (this session)", true], ["all of laptop", false]])
    assert.strictEqual(whoChoices({ ...merge, instanceId: "jwt:ci:repo:acme/web:push" }, timed).text, "all of laptop")
    assert.strictEqual(whoChoices(merge, timed).text, "laptop")
    assert.deepStrictEqual(widthCapOf(grants([only]), undefined), { minutes: 1440, uses: 100 })
  })

  it("selects one choice of each word, and choosing it again changes nothing", () => {
    const grouped: FormDetail = merge.options?.forAWhile == null ? assert.fail("no grants") : { ...merge, options: { ...merge.options, forAWhile: { ...merge.options.forAWhile, group: { id: "g", label: "this session" } } } }
    for (const [name, d] of Object.entries({ merge, grouped, rerun, slack, mail, plain, hetzner })) {
      assert.isTrue(reachedPicks(d).some(({ pick }) => pick._tag === "ForAWhile" && pick.uses !== undefined), `${name}: no count reached`)
      assert.deepStrictEqual(wrongSelections(d), [], name)
    }
    const reached = (d: FormDetail) => new Set(reachedPicks(d).flatMap(({ words: shown }) => shown.map(({ word }) => word)))
    assert.deepStrictEqual([...reached(grouped)].toSorted(), ["count", "pr", "repo", "time", "who"])
  })
})

describe("a teardown width", () => {
  const create = sentence`create ${choice("server", "server build")}`
  const teardownParts: Sentence = [...create, { kind: "word", text: ", then " }, { kind: "fact", text: "delete only that server" }]
  const teardownWidth = width("teardown", teardownParts, { teardown: true, cap: { minutes: 60, uses: 1 }, stillAsks: ["any other create or delete"] })
  const server = detail(create, { once: "This create only", forAWhile: grants([width("server", create), teardownWidth]), stopAsking: null })
  const only = detail(create, { once: "This create only", forAWhile: grants([teardownWidth]), stopAsking: null })
  const texts = (d: FormDetail, pick: ApprovalPick) => timeChoices(d, pick, 0).choices.map((c) => c.text)
  const teardownPick = (d: FormDetail) => timeChoices(d, once, 0).choices.find((c) => c.text === "just once, and delete it within 1 h")?.pick ?? once

  it("is a choice of the time picker beside just once, not a wider reach", () => {
    assert.deepStrictEqual(texts(server, once).slice(0, 2), ["just once", "just once, and delete it within 1 h"])
    assert.isTrue(timeChoices(server, once, 0).choices[0]?.selected)
    assert.deepStrictEqual(formParts(server, once).flatMap((p) => p.choices.map((c) => c.text)).filter((x) => x.includes("delete")), [])
    // Where it is the only width, no time lets a second create through.
    assert.deepStrictEqual(texts(only, once).filter((x) => x.startsWith("for ")), [])
  })

  it("says what it deletes, offers shorter times and no count", () => {
    const pick = teardownPick(server)
    assert.deepInclude(pick, { _tag: "ForAWhile", key: "teardown", minutes: 60 })
    assert.strictEqual(sentenceText(pickParts(server, pick)), "create server build, then delete only that server")
    const times = texts(server, pick)
    assert.strictEqual(times[0], "just once")
    assert.isTrue(times.some((x) => x.startsWith("delete it within 15 min, until ")))
    assert.isFalse(times.some((x) => x.startsWith("for ")))
    assert.deepStrictEqual(countChoices(server.options, pick), { count: 1, choices: [] })
    assert.deepStrictEqual(stillAsksOf(server.options, pick), ["any other create or delete"])
  })

  it("does not hijack another time from just once into teardown", () => {
    const customFromOnce = customTimePick(server.options, once, timeChoices(server, once, 0).choices)
    assert.deepInclude(customFromOnce, { _tag: "ForAWhile", key: "server" })
    assert.isNull(customTimePick(server.options, teardownPick(server), timeChoices(server, teardownPick(server), 0).choices))
  })
})

describe("several values in one yes", () => {
  const request = sentence`${choice("operation", "deploy")} ${choice("target", "the Worker api")}`
  const wide = sentence`${choice("operation", "do any operation of deploy")} ${choice("target", "the Worker api")}`
  const [exact, wideGrant] = [width("exact", request), width("anyOperation", wide)]
  const resource = { reach: "resource" as const, chip: "this Worker", sentence: "any deploy of api", stillAsks: [], highImpact: false, parts: request }
  const options: ApprovalOptions = {
    once: "",
    forAWhile: grants([exact, wideGrant]),
    stopAsking: { label: "Stop asking", reaches: [resource, { ...resource, reach: "account" }] },
    selection: {
      current: "worker/api",
      currentLabel: "api",
      noun: "Worker",
      plural: "Workers",
      width: "anyOperation",
      reach: "resource",
      max: 3,
      values: [
        { value: "worker/web", label: "web", waiting: true },
        { value: "worker/docs", label: "docs", waiting: false },
        { value: "worker/shop", label: "shop", waiting: false },
      ],
    },
  }
  const grant = pickWidth(options, wideGrant, once)

  it("turns a yes for once into a grant that holds them, and drops the set with the last one", () => {
    const picked = pickSelected(options, once, ["worker/web"])
    assert.deepInclude(picked, { _tag: "ForAWhile", key: "anyOperation", selected: ["worker/web"] })
    assert.deepStrictEqual(pickSelected(options, picked, []), grant)
    assert.strictEqual(pickSelected(options, once, []), once)
  })

  it("keeps the set across a change of time or to from now on, and drops it where one value is all there is", () => {
    const picked = pickSelected(options, grant, ["worker/web"])
    assert.deepStrictEqual(selectedOf(pickWidth(options, wideGrant, picked, 15)), ["worker/web"])
    assert.deepStrictEqual(selectedOf(pickReach(resource, picked, options)), ["worker/web"])
    assert.deepStrictEqual(selectedOf(pickReach({ ...resource, reach: "account" }, picked, options)), [])
    assert.deepStrictEqual(selectedOf(pickWidth(options, exact, picked)), [])
    assert.strictEqual(spokenSelection(options, picked), ", and web")
  })

  it("holds only what the options still offer, under the most a yes names", () => {
    assert.isTrue(pickHolds(options, pickSelected(options, grant, ["worker/web", "worker/docs"])))
    assert.isFalse(pickHolds(options, pickSelected(options, grant, ["worker/web", "worker/docs", "worker/shop"])))
    assert.isFalse(pickHolds(options, pickSelected(options, grant, ["worker/planted"])))
    const { selection: _gone, ...without } = options
    assert.isFalse(pickHolds(without, pickSelected(options, grant, ["worker/web"])))
  })

  it("opens from the target word only, and not once the policy change reaches all of them", () => {
    const [operation, target] = [choice("operation", "deploy"), choice("target", "the Worker api")]
    assert.isTrue(takesSeveral(options, grant, target))
    assert.isFalse(takesSeveral(options, grant, operation))
    assert.isFalse(takesSeveral(options, { _tag: "StopAsking", reach: "account" }, target))
  })
})
