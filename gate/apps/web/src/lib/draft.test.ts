import { defaultPolicy, diffChatops, discoverChatops } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import {
  addChatopsWordRepo,
  alwaysAllowHref,
  applyDiscoveryFinding,
  botCommandFromSearch,
  botCommandOf,
  botCommandRule,
  editDraft,
  mapCredential,
  removeChatopsWordRepo,
  setGrantDurations,
  setReadCredential,
  unmapCredential,
} from "./draft"

const acme = defaultPolicy(["acme"])

describe("credential map edits", () => {
  it("map a credential to an owner, replacing what either had, and remove it", () => {
    const one = Result.getOrThrow(mapCredential(acme, " GitHub-Acme ", "@Acme"))
    assert.deepStrictEqual(one.credentials, [{ credential: "github-acme", owner: "acme" }])
    const moved = Result.getOrThrow(mapCredential(one, "github-acme2", "acme"))
    assert.deepStrictEqual(moved.credentials, [{ credential: "github-acme2", owner: "acme" }])
    const none = Result.getOrThrow(unmapCredential(moved, "github-acme2"))
    assert.isFalse("credentials" in none)
  })

  it("refuse an id or owner that is not one", () => {
    assert.isTrue(Result.isFailure(mapCredential(acme, "github acme", "acme")))
    assert.isTrue(Result.isFailure(mapCredential(acme, "github-acme", "a/b")))
  })

  it("set and clear the read credential", () => {
    const set = Result.getOrThrow(setReadCredential(acme, "github-ro"))
    assert.strictEqual(set.readCredential, "github-ro")
    assert.isFalse("readCredential" in Result.getOrThrow(setReadCredential(set, "")))
  })
})

describe("C-policy-grant-durations: the durations typed on the policy page", () => {
  it("sorts them, keeps each once, and offers the defaults again when empty", () => {
    const set = Result.getOrThrow(setGrantDurations(acme, "2 h, 30 min, 120m, 1 h 30 min"))
    assert.deepStrictEqual(set.grantDurations, [30, 90, 120])
    assert.isFalse("grantDurations" in Result.getOrThrow(setGrantDurations(set, " ")))
    assert.isFalse("grantDurations" in Result.getOrThrow(setGrantDurations(set, "15 min, 1 h, 4 h, 8 h, 24 h")))
  })

  it("refuses a time without a unit, over 24 h, or past eight times", () => {
    assert.deepStrictEqual(setGrantDurations(acme, "15, 60"), Result.fail("Give each time a unit, such as 30 min, 2 h."))
    assert.deepStrictEqual(setGrantDurations(acme, "1.5, 30 min"), Result.fail("Give each time a unit, such as 30 min, 2 h."))
    assert.deepStrictEqual(setGrantDurations(acme, "30 min,"), Result.fail("Give each time a unit, such as 30 min, 2 h."))
    assert.deepStrictEqual(setGrantDurations(acme, "25 h"), Result.fail("At most 24 h."))
    assert.isTrue(Result.isFailure(setGrantDurations(acme, "1m,2m,3m,4m,5m,6m,7m,8m,9m")))
  })
})

describe("C187: a chatops command's match", () => {
  it("C211: the policy page's SetChatopsMatch sets word in place, anywhere drops the field, and no change is refused", () => {
    const index = acme.chatops.findIndex((c) => c.command === "/lgtm")
    const word = Result.getOrThrow(editDraft(acme, { _tag: "SetChatopsMatch", command: "/lgtm", match: "word" }))
    assert.deepStrictEqual(word.chatops[index], { command: "/lgtm", action: "review.approve", match: "word" })
    assert.deepStrictEqual(diffChatops(acme, word).map((c) => c.loosens), [true])
    const back = Result.getOrThrow(editDraft(word, { _tag: "SetChatopsMatch", command: "/LGTM", match: "anywhere" }))
    assert.deepStrictEqual(back, acme)
    assert.deepStrictEqual(editDraft(acme, { _tag: "SetChatopsMatch", command: "/lgtm", match: "anywhere" }), Result.fail("chatops command /lgtm already matches anywhere"))
    assert.deepStrictEqual(editDraft(acme, { _tag: "SetChatopsMatch", command: "/ship", match: "word" }), Result.fail("chatops command /ship is not in the policy"))
  })

  it("C-chatops-word-repos: adds and removes per-repo whole-word scope and tightens only that repo on discovery", () => {
    const one = Result.getOrThrow(addChatopsWordRepo(acme, "/deploy", " Acme/Docs "))
    assert.deepStrictEqual(one.chatops.find((c) => c.command === "/deploy"), {
      command: "/deploy",
      action: "deployment.create",
      wordRepos: ["acme/docs"],
    })
    assert.isTrue(Result.isFailure(addChatopsWordRepo(one, "/deploy", "acme/docs")))
    assert.isTrue(Result.isFailure(addChatopsWordRepo(one, "/deploy", "acme/*")))

    const two = Result.getOrThrow(addChatopsWordRepo(one, "/deploy", "acme/api"))
    assert.deepStrictEqual(two.chatops.find((c) => c.command === "/deploy")?.wordRepos, ["acme/api", "acme/docs"])

    const [finding] = discoverChatops("acme/docs", [
      {
        path: ".github/workflows/deploy.yml",
        text: "on: { issue_comment: { types: [created] } }\njobs: { a: { if: \"contains(github.event.comment.body, '/deploy')\" } }",
      },
    ])
    assert.isDefined(finding)
    if (finding === undefined) return
    // Tightening from discovery removes only acme/docs, keeping acme/api scoped.
    const tightened = applyDiscoveryFinding(two, finding, "acme/docs")
    assert.isDefined(tightened)
    assert.deepStrictEqual(tightened?.chatops.find((c) => c.command === "/deploy")?.wordRepos, ["acme/api"])
    // In a non-scoped repo, /deploy already matches anywhere so the finding is already covered.
    assert.isUndefined(applyDiscoveryFinding(two, finding, "acme/other"))

    const cleared = Result.getOrThrow(removeChatopsWordRepo(one, "/deploy", "acme/docs"))
    assert.deepStrictEqual(cleared, acme)
  })
})

describe("persona-03 §4: always allow a bot command on a repo", () => {
  const wanted = { repo: "acme/web", bot: "@coderabbitai", command: "full review" }

  it("goes from an asked bot.invoke to the policy page's address and back", () => {
    const asked = { action: "bot.invoke", targets: { repo: "acme/web", pr: 12, bot: "@coderabbitai", command: "full review" } }
    assert.deepStrictEqual(botCommandOf(asked), wanted)
    const href = alwaysAllowHref(wanted)
    assert.strictEqual(href, "/policy?repo=acme%2Fweb&bot=%40coderabbitai&command=full+review")
    assert.deepStrictEqual(botCommandFromSearch(href.slice("/policy".length)), wanted)
    // Free text names no command, so there is nothing to always allow.
    assert.isUndefined(botCommandOf({ action: "bot.invoke", targets: { repo: "acme/web", pr: 12, bot: "@claude" } }))
    assert.isUndefined(botCommandOf({ action: "review.approve", targets: { repo: "acme/web", command: "@coderabbitai approve" } }))
    assert.isUndefined(botCommandFromSearch("?repo=acme%2Fweb&bot=%40claude"))
  })

  it("makes an allow rule naming the bot and the exact command, and refuses one that is not", () => {
    assert.deepStrictEqual(Result.getOrThrow(botCommandRule(wanted)), {
      action: "bot.invoke",
      repo: "acme/web",
      when: { bot: "@coderabbitai", command: "full review" },
      mode: "allow",
    })
    assert.isTrue(Result.isFailure(botCommandRule({ ...wanted, command: "review*" })))
    assert.isTrue(Result.isFailure(botCommandRule({ ...wanted, repo: "Acme/Web" })))
  })
})
