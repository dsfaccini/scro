import { defaultPolicy, diffChatops } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import {
  alwaysAllowHref,
  botCommandFromSearch,
  botCommandOf,
  botCommandRule,
  editDraft,
  mapCredential,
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
