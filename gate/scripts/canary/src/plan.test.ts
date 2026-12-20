import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { actionNames, actions } from "@scro/core/github"
import { describe, expect, it } from "vitest"
import { repoRoot } from "../../../e2e/src/paths"
import { parseConfig, readConfig, scratchOwner } from "./config"
import { commandsOf, type Command, type Expand, type Item, type Output } from "./item"
import { tokenPermissions, tokenPrefillUrl } from "./permissions"
import { plan } from "./plan"
import { expand, foreignOwners, modeAgrees, observedMode, PlanError, preflightTargets, probeIntervalMs } from "./runner"
import { globalSteps, setupSteps } from "./setup"
import { verifyTags } from "./verify"

const reviewsDir = join(repoRoot, "docs", "reviews")

/** `**[verify…]**` tags in a review, without the legend line that explains the tag. */
const tagCount = (text: string) =>
  (text.match(/\*\*\[verify/g) ?? []).length - (text.match(/\*\*\[verify\]\*\* (marks|a claim)/g) ?? []).length

const scratch: Readonly<Record<string, string>> = { owner: "fixture-owner", OWNER: "FIXTURE-OWNER", repo: "canary-main", private: "canary-private", PRIVATE: "CANARY-PRIVATE" }
const fillScratch = (text: string) => text.replace(/%([A-Za-z_]+)%/g, (_, name: string) => scratch[name] ?? "x1")

describe("the canary plan", () => {
  it("names the same actions as docs/actions.md, and runs each once", () => {
    const table = readFileSync(join(repoRoot, "docs", "actions.md"), "utf8")
      .split("\n")
      .filter((line) => line.startsWith("| `"))
      .flatMap((line) => [...(line.split("|")[1] ?? "").matchAll(/`([a-z_.]+)`/g)].map((m) => m[1]))
    expect(new Set(table)).toEqual(new Set(actionNames))
    const covered = new Set(plan.flatMap((item) => item.actions))
    expect(actionNames.filter((name) => !covered.has(name))).toEqual([])
  })

  it("gives each action its default mode in an item that leads with it", () => {
    const missing = actionNames.filter(
      (name) =>
        !plan.some((item) => item.actions[0] === name && item.mode === (item.noOwner === true ? "deny" : actions[name].defaultMode)),
    )
    expect(missing).toEqual([])
    expect(plan.filter((i) => i.noOwner === true && i.mode !== "deny").map((i) => i.id)).toEqual([])
  })

  it("has unique ids, an approver for every ask, and a reason for every skip", () => {
    expect(new Set(plan.map((i) => i.id)).size).toBe(plan.length)
    expect(plan.filter((i) => i.mode === "ask" && i.approver === undefined).map((i) => i.id)).toEqual([])
    expect(plan.filter((i) => i.approver !== undefined && i.mode !== "ask").map((i) => i.id)).toEqual([])
    expect(plan.filter((i) => i.brokerMayRefuse === true && i.mode !== "deny").map((i) => i.id)).toEqual([])
  })

  it("names no owner but the scratch owner", () => {
    const commands = [...plan.flatMap(commandsOf), ...[...setupSteps, ...globalSteps].map((step) => step.command)]
    expect(() => preflightTargets("fixture-owner", scratch, commands)).not.toThrow()
  })
})

describe("the review [verify] tags", () => {
  it("lists every tag of each tracked review, in the review's words", () => {
    for (const file of readdirSync(reviewsDir).filter((f) => f.endsWith(".md"))) {
      const text = readFileSync(join(reviewsDir, file), "utf8").replace(/\s+/g, " ")
      const tags = verifyTags.filter((t) => t.review === file)
      expect(tags.length, file).toBe(tagCount(text))
      for (const tag of tags) expect(text, tag.id).toContain(tag.quote)
    }
  })

  it("answers every tag in reach with a plan item, and only those", () => {
    const answered = new Set(plan.flatMap((item) => item.verify ?? []))
    expect(verifyTags.filter((t) => t.outOfReach === undefined && !answered.has(t.id)).map((t) => t.id)).toEqual([])
    expect(verifyTags.filter((t) => t.outOfReach !== undefined && answered.has(t.id)).map((t) => t.id)).toEqual([])
    const known = new Set(verifyTags.map((t) => t.id))
    expect([...answered].filter((id) => !known.has(id))).toEqual([])
  })
})

describe("the token", () => {
  it("asks for every permission an item or the setup names, and nothing else", () => {
    const listed = tokenPermissions(plan).map((p) => p.permission)
    expect(listed).toContain("Workflows")
    expect(listed).toContain("Administration")
    expect(listed).not.toContain("Environments")
    expect(plan.filter((i) => i.skip === undefined).flatMap((i) => i.permissions).filter((p) => !listed.includes(p))).toEqual([])
  })

  it("prefills the token page with every listed permission at write", () => {
    const url = tokenPrefillUrl(plan, "fixture-owner")
    expect(url).toBe(
      "https://github.com/settings/personal-access-tokens/new?name=scro+canary&description=scro+canary+runner%2C+fixture-owner+scratch+repos&target_name=fixture-owner&expires_in=30&actions=write&administration=write&statuses=write&contents=write&deployments=write&issues=write&merge_queues=write&pull_requests=write&repository_advisories=write&secrets=write&actions_variables=write&workflows=write",
    )
    const writes = [...new URL(url).searchParams.values()].filter((v) => v === "write")
    expect(writes).toHaveLength(tokenPermissions(plan).length)
  })
})

describe("the scratch owner", () => {
  it("requires an explicit owner in the private config", () => {
    expect(() => scratchOwner(new Map())).toThrow("CANARY_SCRATCH_OWNER is missing")
    expect(() => scratchOwner(new Map([["CANARY_SCRATCH_OWNER", ""]]))).toThrow("CANARY_SCRATCH_OWNER is missing")
  })

  it("refuses more than one scratch-owner definition", () => {
    expect(() => parseConfig("CANARY_SCRATCH_OWNER=fixture-owner\nCANARY_SCRATCH_OWNER=other-owner"))
      .toThrow("CANARY_SCRATCH_OWNER must be set once")
  })

  it("reads only an operator-owned config outside the checkout", () => {
    const dir = mkdtempSync(join(tmpdir(), "canary-config-fixture-"))
    try {
      const checkout = join(dir, "checkout")
      const outside = join(dir, "canary.conf")
      const inside = join(checkout, "canary.conf")
      const contents = "CANARY_SCRATCH_OWNER=fixture-owner\n"
      mkdirSync(checkout)
      writeFileSync(outside, contents, { mode: 0o600 })
      writeFileSync(inside, contents, { mode: 0o600 })

      expect(scratchOwner(readConfig(outside, checkout).config)).toBe("fixture-owner")
      expect(() => readConfig(inside, checkout)).toThrow("must be outside the repository")
      chmodSync(outside, 0o644)
      expect(() => readConfig(outside, checkout)).toThrow("no group or other permissions")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("accepts a GitHub login and rejects owner patterns or path fragments", () => {
    expect(scratchOwner(new Map([["CANARY_SCRATCH_OWNER", "Fixture-Owner"]]))).toBe("fixture-owner")
    for (const invalid of ["*", "other/owner", "-owner", "owner-", "bad--owner", "bad;owner", "a".repeat(40)]) {
      expect(() => scratchOwner(new Map([["CANARY_SCRATCH_OWNER", invalid]]))).toThrow("CANARY_SCRATCH_OWNER must be a GitHub login")
    }
  })
})

describe("the runner", () => {
  it("rejects mismatched variables and commands during preflight", () => {
    const own = { tool: "gh", args: ["api", "repos/%owner%/%repo%/issues/%issue%"] } satisfies Command
    const otherTargets: ReadonlyArray<Command> = [
      { tool: "gh", args: ["api", "repos/other-owner/canary-main/issues"] },
      { tool: "gh", args: ["api", "user/starred/other-owner/canary-main"] },
      { tool: "gh", args: ["api", "graphql", "-f", 'query={repository(owner:"other-owner",name:"canary-main"){name}}'] },
    ]

    expect(() => preflightTargets("fixture-owner", scratch, [own])).not.toThrow()
    expect(() => preflightTargets("fixture-owner", { ...scratch, owner: "other-owner" }, [own])).toThrow(PlanError)
    expect(() => preflightTargets("fixture-owner", { ...scratch, OWNER: "OTHER-OWNER" }, [own])).toThrow(PlanError)
    for (const command of otherTargets) {
      expect(() => preflightTargets("fixture-owner", scratch, [command])).toThrow(PlanError)
    }
  })

  it("fills variables and refuses an unknown one", () => {
    expect(expand("repos/%owner%/%repo%?a=%2F%x%", { owner: "o", repo: "r", x: "1" })).toBe("repos/o/r?a=%2F1")
    expect(() => expand("%missing%", {})).toThrow(PlanError)
  })

  it("finds an owner a command names besides the scratch owner", () => {
    expect(foreignOwners("gh api repos/fixture-owner/canary-main && gh repo create FIXTURE-OWNER/canary-x", "fixture-owner")).toEqual([])
    expect(foreignOwners("gh api repos/acme/web", "fixture-owner")).toEqual(["acme"])
    expect(foreignOwners("git clone https://github.com/acme/x", "fixture-owner")).toEqual(["acme"])
    expect(foreignOwners("gh issue transfer 1 acme/canary-main", "fixture-owner")).toEqual(["acme"])
    expect(foreignOwners("gh api orgs/acme -X PATCH", "fixture-owner")).toEqual(["acme"])
  })

  it("reads the mode from scro's record", () => {
    const decision = (d: "allow" | "deny", approvalId: string | null = null) => ({ request: "", decision: d, approvalId })
    expect(observedMode({ decisions: [decision("allow")], approvalsOpened: 0 })).toBe("allow")
    expect(observedMode({ decisions: [decision("allow"), decision("deny")], approvalsOpened: 0 })).toBe("deny")
    expect(observedMode({ decisions: [decision("allow", "apr_1")], approvalsOpened: 1 })).toBe("ask")
    expect(observedMode({ decisions: [decision("deny", "apr_1")], approvalsOpened: 0 })).toBe("ask")
    expect(observedMode({ decisions: [], approvalsOpened: 0 })).toBe("none")
  })

  it("lets a broker refusal stand for a deny only where the plan says the proxy process may refuse", () => {
    const item = plan.find((i) => i.id === "credential.write.deploy-key")
    const other = plan.find((i) => i.id === "repo.delete")
    expect(item !== undefined && modeAgrees(item, "none")).toBe(true)
    expect(other !== undefined && modeAgrees(other, "none")).toBe(false)
    expect(other !== undefined && modeAgrees(other, "deny")).toBe(true)
  })
})

describe("the expectations the first real-GitHub runs corrected (docs/canary/2026-10-24-1501Z.md, -1533Z.md)", () => {
  const item = (id: string): Item => {
    const found = plan.find((i) => i.id === id)
    if (found === undefined) throw new Error(`no plan item ${id}`)
    return found
  }
  const fill: Expand = fillScratch
  const out = (code: number, stdout: string, stderr = ""): Output => ({ code, stdout, stderr })

  it("lets the proxy process's refusal stand for the deny where the proxy process's GitHub preset refuses first", () => {
    for (const id of ["codespace.access", "verify.path-encoded-slash", "verify.path-dot-segment", "verify.method-override-header"]) {
      expect(modeAgrees(item(id), "none"), id).toBe(true)
    }
  })

  it("expects the proxy process's 400 for a method override header, not a comment GitHub created", () => {
    const effect = item("verify.method-override-header").effect
    const check = effect.kind === "none" ? effect.check : undefined
    const expect_ = check?.expect
    expect(check?.command).toBeUndefined()
    const refusal = "gh: scro: method override headers are refused; send the method you mean without X-HTTP-Method-Override, X-HTTP-Method or X-Method-Override (HTTP 400)"
    expect(expect_?.(out(1, "", refusal), fill)).toBe(true)
    expect(expect_?.(out(0, '{"id":6385955002,"body":"canary x1"}'), fill)).toBe(false)
  })

  it("expects scro to deny a gist, which no mapped token covers (D182)", () => {
    expect(item("gist.write").mode).toBe("deny")
  })

  it("edits the semicolon item's title to a new value, so a PATCH that went through shows", () => {
    const semicolon = item("verify.semicolon-query")
    const title = semicolon.command.args.find((a) => a.startsWith("title="))?.slice("title=".length) ?? ""
    const prepared = semicolon.prepare?.[0]?.command.args[semicolon.prepare[0].command.args.indexOf("--title") + 1] ?? ""
    const check = semicolon.effect.kind === "none" ? semicolon.effect.check?.expect : undefined
    expect(check?.(out(0, `${fill(prepared)}\n`), fill)).toBe(true)
    expect(check?.(out(0, `${fill(title)}\n`), fill)).toBe(false)
  })

  it("reads a cancelled run for minutes: GitHub cancels asynchronously", () => {
    const effect = item("workflow.cancel").effect
    const tries = effect.kind === "change" ? (effect.check.tries ?? 6) : 0
    expect(tries * probeIntervalMs).toBeGreaterThanOrEqual(180_000)
  })
})
