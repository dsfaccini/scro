import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import actionsDoc from "../../../../docs/actions.md?raw"
import { ActionName, actionNames, actions, type GrantCap, isHighImpact, isLocked } from "./actions"

describe("actions", () => {
  it("has metadata for every action name and no others", () => {
    assert.deepStrictEqual(Object.keys(actions).sort(), [...actionNames].sort())
  })

  it("locks the credential-or-access-grant category and repo.delete (D15, D24, C34)", () => {
    const lockedNames = actionNames.filter(isLocked).sort()
    assert.deepStrictEqual(lockedNames, [
      "access.invite",
      "codespace.access",
      "credential.write",
      "repo.delete",
      "repo.make_public",
      "repo.transfer",
      "webhook.write",
      "workflow.token_permissions",
    ])
  })

  it("asks for the removals of keys, tokens and access, which hand out nothing (C34)", () => {
    for (const name of ["credential.remove", "access.remove"] as const) {
      assert.strictEqual(actions[name].defaultMode, "ask", name)
      assert.strictEqual(actions[name].grantCap, "none", name)
      assert.isTrue(isHighImpact(name), name)
    }
  })

  it("gives a loophole warning to each action that can hand the repo's secrets or a token to a run", () => {
    const warned = actionNames.filter((name) => actions[name].loophole !== undefined).sort()
    assert.deepStrictEqual(warned, [
      "bot.invoke",
      "deployment.create",
      "environment.approve",
      "git.push",
      "tag.push",
      "workflow.approve",
      "workflow.dispatch",
      "workflow.rerun",
    ])
    for (const name of warned) assert.isFalse(isLocked(name), name)
  })

  it("gives every locked action deny and no grant", () => {
    for (const name of actionNames.filter(isLocked)) {
      assert.strictEqual(actions[name].defaultMode, "deny", name)
      assert.strictEqual(actions[name].grantCap, "none", name)
    }
  })

  it("keeps deny-default actions ungrantable except bounded repo-scaffolding actions", () => {
    const scaffolding = new Set(["repo.settings", "repo.protection"])
    for (const name of actionNames) {
      if (actions[name].defaultMode !== "deny") continue
      if (scaffolding.has(name)) {
        assert.deepStrictEqual(actions[name].grantCap, { minutes: 15, uses: 5 }, name)
        assert.isString(actions[name].capReason, name)
      } else {
        assert.strictEqual(actions[name].grantCap, "none", name)
      }
    }
    assert.deepStrictEqual(actions["repo.create"].grantCap, { minutes: 15, uses: 5 })
    assert.isString(actions["repo.create"].capReason)
  })

  it("mirrors the defaults and grant caps in docs/actions.md", () => {
    const lines = actionsDoc.split("\n")
    const header = lines.findIndex((line) => line.startsWith("| Action | What | Default mode | Grants |"))
    const rows = lines.slice(header + 2)
    const table = rows.slice(0, rows.findIndex((line) => !line.startsWith("| `")))
    // A mode cell leads with the mode a fresh policy gives, e.g. `allow; `ask` on the default branch`;
    // a grants cell with the cap, e.g. `1 h, 20 uses; a grant pins the commit, so none is offered`, or is `—` or `none`.
    const documented = table.flatMap((line) => {
      const [, names = "", , modeCell = "", grantCell = ""] = line.split("|")
      const mode = /^(locked deny|allow|ask|deny)\b/.exec(modeCell.replaceAll("**", "").trim())?.[1] ?? modeCell.trim()
      const limit = /^(\d+) (h|min), (\d+) uses\b/.exec(grantCell.trim())
      const grants =
        limit === null
          ? grantCell.trim() === "—"
            ? "none"
            : grantCell.trim()
          : `${limit[2] === "h" ? Number(limit[1]) * 60 : Number(limit[1])} min, ${limit[3]} uses`
      return [...names.matchAll(/`([a-z_.]+)`/g)].map((m) => [m[1] ?? "", `${mode}; ${grants}`])
    })
    assert.strictEqual(documented.length, actionNames.length)
    const capText = (cap: GrantCap) => (cap === "none" ? "none" : `${cap.minutes} min, ${cap.uses} uses`)
    assert.deepStrictEqual(
      Object.fromEntries(documented),
      Object.fromEntries(
        actionNames.map((name) => [name, `${isLocked(name) ? "locked " : ""}${actions[name].defaultMode}; ${capText(actions[name].grantCap)}`]),
      ),
    )
  })

  it("caps grants of the daily actions at 24 h, a push at 250 uses and the rest at 100, keeps 1 h for the others, and grants no release publish or unnamed write", () => {
    const daily = ["pr.merge", "pr.auto_merge", "label.add", "label.remove", "label.manage", "branch.delete", "pr.retarget", "review.dismiss", "comment.delete"] as const
    for (const name of daily) assert.deepStrictEqual(actions[name].grantCap, { minutes: 1440, uses: 100 }, name)
    assert.deepStrictEqual(actions["git.push"].grantCap, { minutes: 1440, uses: 250 })
    for (const name of ["review.approve", "workflow.rerun", "tag.push", "tag.delete", "workflow.dispatch", "advisory.publish"] as const) {
      assert.deepStrictEqual(actions[name].grantCap, { minutes: 60, uses: 20 }, name)
    }
    assert.deepStrictEqual(actions["status.set"].grantCap, { minutes: 60, uses: 50 })
    assert.strictEqual(actions["release.publish"].grantCap, "none")
    assert.strictEqual(actions["write.other"].grantCap, "none")
  })

  it("lets only the person allow publishing an advisory or changing its collaborators (C223)", () => {
    assert.strictEqual(actions["advisory.write"].defaultMode, "allow")
    for (const name of ["advisory.publish", "advisory.collaborators", "advisory.report"] as const) {
      assert.strictEqual(actions[name].defaultMode, "ask", name)
    }
    assert.strictEqual(actions["advisory.collaborators"].grantCap, "none")
    assert.strictEqual(actions["advisory.report"].grantCap, "none")
    assert.deepStrictEqual(
      actionNames.filter((name) => name.startsWith("advisory.") && isHighImpact(name)),
      ["advisory.publish", "advisory.collaborators"],
    )
  })

  it("decodes action names and rejects unknown ones", () => {
    assert.strictEqual(Schema.decodeUnknownSync(ActionName)("pr.merge"), "pr.merge")
    assert.throws(() => Schema.decodeUnknownSync(ActionName)("token.mint"))
  })
})
