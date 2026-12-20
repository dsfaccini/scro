/**
 * `/v1/vault/*` (`proxy/docs/vault-relay.md`): the transport and its
 * refusals, verification against the proxy process's passkey list, the
 * sign-in hand-off, the re-sign of a version signed before phase 4, and the
 * deploy migration's expiry of intents before version 3.
 */
import { canonicalJson, defaultPolicy, loopholeContext, type Policy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  approve,
  begin,
  brokerCall,
  decode,
  enroll,
  liftFreeze,
  lockedSinceStart,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  setUpPhone,
  signIn,
  signPolicy,
  tap,
  TestBrowser,
  TestVault,
  TestWorld,
  testLayer,
  unlist,
  vaultCall,
  vaultOrigin,
  worldLayer,
} from "../../../test/harness"
import { PolicyInForce, SessionStatus } from "../../lib/api"
import { listApprovals } from "../approvals/handlers"
import { ApprovalStore } from "../approvals/store"
import { ceremonyTtlMillis } from "../ceremonies"
import { sha256Base64Url } from "../crypto"
import { expireBeforeIntentV3 } from "../db/migrations/0022_vault_ceremonies"
import { expireBeforeBodyHmac } from "../db/migrations/0025_body_hmac"
import { createPolicyDraft, getPolicy } from "../policy/handlers"
import { sessionStatus } from "../session-routes"
import { finishSignIn, signInCodeTtlMillis, startSignIn } from "../signin"
import { vault } from "./calls"

const Refusal = Schema.Struct({ error: Schema.String, message: Schema.String })
const refusal = (reply: { readonly status: number; readonly body: unknown }) => {
  const body = Schema.decodeUnknownSync(Refusal, { onExcessProperty: "error" })(reply.body)
  return [reply.status, body.error]
}

const ModelOf = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
    base: Schema.optionalKey(Schema.NullOr(Schema.Struct({ version: Schema.Int, assertion: Schema.Unknown }))),
    context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })),
  }),
})

const send = (name: string, init: { readonly body: string; readonly headers: Record<string, string> }) =>
  Effect.gen(function* () {
    const response = yield* vault(new Request(`http://gate.internal/v1/vault/${name}`, { method: "POST", ...init }))
    return { status: response.status, body: yield* Effect.promise((): Promise<unknown> => response.json()) }
  })

const relayHeaders = {
  authorization: "Bearer test-authorizer-secret-0123456789abcdef",
  "x-scro-vault-origin": vaultOrigin,
  "content-type": "application/json",
}

describe("the vault relay's transport", () => {
  it.effect("takes only the seam secret and the configured vault origin, and refuses in the relay's shape", () =>
    Effect.gen(function* () {
      const body = JSON.stringify({ nonce: "AAAAAAAAAAAAAAAAAAAAAA" })
      const { authorization: _a, ...noBearer } = relayHeaders
      assert.deepStrictEqual(refusal(yield* send("signin.begin", { body, headers: noBearer })), [401, "unauthorized"])
      assert.deepStrictEqual(
        refusal(yield* send("signin.begin", { body, headers: { ...relayHeaders, authorization: "Bearer wrong" } })),
        [401, "unauthorized"],
      )
      const { "x-scro-vault-origin": _o, ...noOrigin } = relayHeaders
      assert.deepStrictEqual(refusal(yield* send("signin.begin", { body, headers: noOrigin })), [400, "bad_request"])
      // A vault origin other than SCRO_GATE_VAULT_URL's: a misconfiguration fails closed.
      for (const origin of ["https://evil.example", "http://vault.example", "https://vault.example:8443"]) {
        assert.deepStrictEqual(
          refusal(yield* send("signin.begin", { body, headers: { ...relayHeaders, "x-scro-vault-origin": origin } })),
          [400, "bad_request"],
        )
      }
      assert.deepStrictEqual(refusal(yield* send("passkey.add", { body, headers: relayHeaders })), [404, "not_found"])
      assert.deepStrictEqual(
        refusal(yield* send("signin.begin", { body, headers: { ...relayHeaders, "content-type": "text/plain" } })),
        [400, "bad_request"],
      )
      assert.deepStrictEqual(refusal(yield* send("signin.begin", { body: "{", headers: relayHeaders })), [400, "bad_request"])
      // Strict JSON: an unknown key, a missing key or a wrong type.
      for (const extra of [{ nonce: "AAAAAAAAAAAAAAAAAAAAAA", more: 1 }, {}, { nonce: 7 }, { nonce: "short" }]) {
        assert.deepStrictEqual(
          refusal(yield* send("signin.begin", { body: JSON.stringify(extra), headers: relayHeaders })),
          [400, "bad_request"],
        )
      }
      const big = JSON.stringify({ nonce: "A".repeat(65 * 1024) })
      assert.deepStrictEqual(refusal(yield* send("signin.begin", { body: big, headers: relayHeaders })), [400, "bad_request"])
      // A chunked body carries no Content-Length; the read stops past 64 KiB (C296).
      let sent = 0
      const stream = new ReadableStream<Uint8Array>({
        pull: (controller) => {
          if (sent === 64) return controller.close()
          sent++
          controller.enqueue(new Uint8Array(16 * 1024).fill(0x20))
        },
      })
      const init: RequestInit & { readonly duplex: "half" } = { method: "POST", headers: relayHeaders, body: stream, duplex: "half" }
      const chunked = yield* vault(new Request("http://gate.internal/v1/vault/signin.begin", init))
      assert.deepStrictEqual(refusal({ status: chunked.status, body: yield* Effect.promise((): Promise<unknown> => chunked.json()) }), [400, "bad_request"])
      assert.isBelow(sent, 64)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a ceremony lives 5 minutes and is taken once", () =>
    Effect.gen(function* () {
      const { phone } = yield* setUpPhone
      const browser = new TestBrowser()
      const started = yield* browser.post(startSignIn, "/api/signin/start", {}).pipe(Effect.flatMap(decode(Schema.Struct({ nonce: Schema.String }))))
      const begun = Result.getOrThrow(yield* begin("signin.begin", { nonce: started.nonce }))
      const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
      yield* TestClock.adjust(ceremonyTtlMillis)
      assert.deepStrictEqual(
        refusal(yield* vaultCall("signin.finish", { ceremony_id: begun.ceremony_id, assertion })),
        [410, "ceremony_gone"],
      )
      assert.deepStrictEqual(
        refusal(yield* vaultCall("signin.finish", { ceremony_id: "AAAAAAAAAAAAAAAAAAAAAA", assertion })),
        [410, "ceremony_gone"],
      )
    }).pipe(Effect.provide(testLayer)),
  )
})

describe("verification against the proxy process's passkey list", () => {
  it.effect("GET /api/session tells a browser with no session that the vault is locked since a start, so its pages lead to the unlock", () =>
    Effect.gen(function* () {
      yield* setUpPhone
      const state = yield* TestVault
      const read = Effect.gen(function* () {
        const { vault, passkeysAvailable, signedIn } = yield* new TestBrowser().get(sessionStatus, "/api/session").pipe(Effect.flatMap(decode(SessionStatus)))
        return { vault, passkeysAvailable, signedIn }
      })
      assert.deepStrictEqual(yield* read, { vault: "unlocked", passkeysAvailable: true, signedIn: false })
      lockedSinceStart(state)
      assert.deepStrictEqual(yield* read, { vault: "locked", passkeysAvailable: false, signedIn: false })
      state.state = Option.none()
      assert.deepStrictEqual(yield* read, { vault: null, passkeysAvailable: false, signedIn: false })
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("fails closed when the gate cannot read the list", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const state = yield* TestVault
      state.available = false
      const reply = yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["octo"]), confirmLoosening: true })
      assert.deepStrictEqual(refusal(reply), [503, "passkeys_unavailable"])
      // The vault page shows its own unlock step after a restart; this text is for any other cause.
      assert.match(JSON.stringify(reply.body), /If the proxy process restarted, unlock the vault first; otherwise check that the gate process reaches it/)
      assert.strictEqual((yield* browser.get(getPolicy, "/api/policy").pipe(Effect.flatMap(decode(PolicyInForce)))).version, null)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a passkey that approves only signs in but is refused on policy.finish (G3)", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const unlocker = newAuthenticator()
      const phone = newAuthenticator()
      yield* enroll(unlocker)
      yield* enroll(phone, "approves only")
      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      const refused = yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["octo"]), confirmLoosening: true })
      assert.deepStrictEqual(refusal(refused), [403, "unlocks_required"])
      const ok = yield* signPolicy(browser, unlocker, { base: null, policy: defaultPolicy(["octo"]), confirmLoosening: true })
      assert.strictEqual(ok.status, 200)
      assert.deepStrictEqual(ok.body, { version: 1 })
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("unfreeze.finish uses the passkey's authority at verification", () =>
    Effect.gen(function* () {
      const unlocker = newAuthenticator()
      const runner = newAuthenticator()
      yield* enroll(unlocker)
      const listed = yield* enroll(runner)
      const sql = yield* SqlClient.SqlClient
      yield* sql`INSERT INTO frozen_branches (pr_repo, pr, repo, branch, head_sha, agent_id, frozen_at)
                 VALUES ('octo/hello', 12, 'octo/hello', 'feature-12', ${"a".repeat(40)}, 'laptop', 1000)`
      const begun = Result.getOrThrow(yield* begin("unfreeze.begin", { pr_repo: "octo/hello", pr: 12, frozen_at: 1000 }))
      const assertion = yield* tap(runner, sha256Base64Url(begun.model.signed.change))
      yield* unlist(listed.credential_id)
      const state = yield* TestVault
      state.passkeys.push({ ...listed, kind: "approves only" })

      assert.deepStrictEqual(
        refusal(yield* vaultCall("unfreeze.finish", { ceremony_id: begun.ceremony_id, assertion })),
        [403, "unlocks_required"],
      )
      assert.strictEqual((yield* liftFreeze(unlocker, "octo/hello", 12, 1000)).status, 200)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("policy.finish uses the passkey's authority at verification", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const publisher = newAuthenticator()
      const listed = yield* enroll(publisher)
      yield* signIn(browser, publisher)
      const { draftId } = yield* browser.post(createPolicyDraft, "/api/policy/drafts", {
        base: null,
        policy: defaultPolicy(["octo"]),
      }).pipe(Effect.flatMap(decode(Schema.Struct({ draftId: Schema.String }))))
      const begun = Result.getOrThrow(yield* begin("policy.begin", { draft_id: draftId }))
      const assertion = yield* tap(publisher, sha256Base64Url(begun.model.signed.change))

      yield* unlist(listed.credential_id)
      const state = yield* TestVault
      state.passkeys.push({ ...listed, kind: "approves only" })

      const reply = yield* vaultCall("policy.finish", { ceremony_id: begun.ceremony_id, confirm_loosening: true, assertion })
      assert.deepStrictEqual(refusal(reply), [403, "unlocks_required"])
      assert.strictEqual((yield* browser.get(getPolicy, "/api/policy").pipe(Effect.flatMap(decode(PolicyInForce)))).version, null)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("takes only the stored assertion shape: id equal to rawId and no extension results", () =>
    Effect.gen(function* () {
      const { phone } = yield* setUpPhone
      const browser = new TestBrowser()
      const started = yield* browser.post(startSignIn, "/api/signin/start", {}).pipe(Effect.flatMap(decode(Schema.Struct({ nonce: Schema.String }))))
      const begun = Result.getOrThrow(yield* begin("signin.begin", { nonce: started.nonce }))
      const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
      for (const changed of [{ ...assertion, rawId: `${assertion.rawId}A` }, { ...assertion, clientExtensionResults: { credProps: { rk: true } } }]) {
        assert.deepStrictEqual(
          refusal(yield* vaultCall("signin.finish", { ceremony_id: begun.ceremony_id, assertion: changed })),
          [400, "bad_request"],
        )
      }
      assert.strictEqual((yield* vaultCall("signin.finish", { ceremony_id: begun.ceremony_id, assertion })).status, 200)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("refuses a sign count that went down against the gate's own last-seen value", () =>
    Effect.gen(function* () {
      const { phone } = yield* setUpPhone
      const browser = new TestBrowser()
      const nonce = () =>
        browser.post(startSignIn, "/api/signin/start", {}).pipe(
          Effect.flatMap(decode(Schema.Struct({ nonce: Schema.String }))),
          Effect.map((s) => s.nonce),
        )
      const first = Result.getOrThrow(yield* begin("signin.begin", { nonce: yield* nonce() }))
      const second = Result.getOrThrow(yield* begin("signin.begin", { nonce: yield* nonce() }))
      const earlier = yield* tap(phone, sha256Base64Url(first.model.signed.change))
      const later = yield* tap(phone, sha256Base64Url(second.model.signed.change))
      assert.strictEqual((yield* vaultCall("signin.finish", { ceremony_id: second.ceremony_id, assertion: later })).status, 200)
      assert.deepStrictEqual(
        refusal(yield* vaultCall("signin.finish", { ceremony_id: first.ceremony_id, assertion: earlier })),
        [403, "assertion_refused"],
      )
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("keeps the signer's public key with every signature, so it verifies with no list", () =>
    Effect.gen(function* () {
      const world = new TestWorld(defaultPolicy(["octo"]))
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "a".repeat(40), title: "t", labels: [] })
      return yield* Effect.gen(function* () {
        const browser = new TestBrowser()
        const phone = newAuthenticator()
        const listed = yield* enroll(phone, "approves only")
        assert.strictEqual((yield* signIn(browser, phone)).status, 200)
        const held = yield* Effect.forkChild(
          brokerCall({ method: "PUT", url: "https://api.github.com/repos/octo/hello/pulls/12/merge", body: JSON.stringify({ sha: "a".repeat(40) }) }),
        )
        const [id = ""] = yield* pendingApprovals(browser)
        assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
        yield* Fiber.join(held)
        const sql = yield* SqlClient.SqlClient
        const Keys = Schema.Array(Schema.Struct({ signer_key: Schema.fromJsonString(Schema.Struct({ credential_id: Schema.String, public_key: Schema.String, alg: Schema.Int })) }))
        const expected = { credential_id: listed.credential_id, public_key: listed.public_key, alg: -7 }
        assert.deepStrictEqual(
          Schema.decodeUnknownSync(Keys)(yield* sql`SELECT signer_key FROM approvals WHERE id = ${id}`).map((r) => r.signer_key),
          [expected],
        )
        const audited = Schema.decodeUnknownSync(Keys)(
          yield* sql`SELECT signer_key FROM audit WHERE signature IS NOT NULL ORDER BY id`,
        ).map((r) => r.signer_key)
        assert.isAbove(audited.length, 1)
        for (const key of audited) assert.deepStrictEqual(key, expected)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )
})

describe("sign-in through the vault page (C18)", () => {
  it.effect("signs the UI origin, and the code works once, for 60 s, only with the cookie of the browser that started", () =>
    Effect.gen(function* () {
      yield* setUpPhone
      const phone = newAuthenticator()
      yield* enroll(phone)
      const browser = new TestBrowser()
      const started = yield* browser.post(startSignIn, "/api/signin/start", {}).pipe(Effect.flatMap(decode(Schema.Struct({ nonce: Schema.String }))))
      const begun = yield* vaultCall("signin.begin", { nonce: started.nonce }).pipe(Effect.flatMap(decode(ModelOf)))
      const change = Schema.decodeUnknownSync(
        Schema.fromJsonString(Schema.Struct({ kind: Schema.Literal("ui.session"), nonce: Schema.String, origin: Schema.String })),
        { onExcessProperty: "error" },
      )(begun.model.signed.change)
      assert.deepStrictEqual([change.origin, change.nonce], ["http://localhost:3000", begun.model.signed.nonce])
      assert.notInclude(begun.model.signed.change, started.nonce)
      // The nonce leads to one ceremony at a time only while it is pending.
      const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
      const { code } = yield* vaultCall("signin.finish", { ceremony_id: begun.ceremony_id, assertion }).pipe(
        Effect.flatMap(decode(Schema.Struct({ code: Schema.String }))),
      )
      assert.match(code, /^[A-Za-z0-9_-]{21}[AQgw]$/)
      assert.deepStrictEqual(refusal(yield* vaultCall("signin.begin", { nonce: started.nonce })), [404, "not_found"])

      // Another browser with the code but not the cookie signs nobody in, and burns the code.
      const elsewhere = new TestBrowser()
      assert.strictEqual((yield* elsewhere.post(finishSignIn, "/api/signin/finish", { code })).status, 400)
      assert.strictEqual((yield* browser.post(finishSignIn, "/api/signin/finish", { code })).status, 400)
      assert.strictEqual((yield* browser.get(listApprovals, "/api/approvals")).status, 401)

      // A code past 60 s.
      const late = new TestBrowser()
      const second = yield* late.post(startSignIn, "/api/signin/start", {}).pipe(Effect.flatMap(decode(Schema.Struct({ nonce: Schema.String }))))
      const again = yield* vaultCall("signin.begin", { nonce: second.nonce }).pipe(Effect.flatMap(decode(ModelOf)))
      const signed = yield* tap(phone, sha256Base64Url(again.model.signed.change))
      const reply = yield* vaultCall("signin.finish", { ceremony_id: again.ceremony_id, assertion: signed }).pipe(
        Effect.flatMap(decode(Schema.Struct({ code: Schema.String }))),
      )
      yield* TestClock.adjust(signInCodeTtlMillis)
      assert.strictEqual((yield* late.post(finishSignIn, "/api/signin/finish", { code: reply.code })).status, 400)

      // The whole hand-off signs in, and the session reads the queue.
      const fresh = new TestBrowser()
      assert.strictEqual((yield* signIn(fresh, phone)).status, 200)
      assert.strictEqual((yield* fresh.get(listApprovals, "/api/approvals")).status, 200)
      assert.notInclude(JSON.stringify([...fresh.cookies.keys()]), "scro-signin")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a session ends once its passkey leaves the proxy process's list", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const laptop = newAuthenticator()
      const laptopBrowser = new TestBrowser()
      assert.strictEqual((yield* setUp(laptopBrowser, laptop)).status, 200)
      yield* unlist(laptop.credentialIds[0] ?? "")
      // The next verification reads the list and ends what the laptop's passkey left.
      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      assert.strictEqual((yield* laptopBrowser.get(listApprovals, "/api/approvals")).status, 401)
      assert.strictEqual((yield* browser.get(listApprovals, "/api/approvals")).status, 200)
      // And it can no longer sign.
      const started = yield* new TestBrowser()
        .post(startSignIn, "/api/signin/start", {})
        .pipe(Effect.flatMap(decode(Schema.Struct({ nonce: Schema.String }))))
      const begun = Result.getOrThrow(yield* begin("signin.begin", { nonce: started.nonce }))
      const assertion = yield* Effect.promise(() =>
        laptop.get({ challenge: sha256Base64Url(begun.model.signed.change), rpId: "vault.example" }),
      )
      assert.deepStrictEqual(
        refusal(yield* vaultCall("signin.finish", { ceremony_id: begun.ceremony_id, assertion })),
        [403, "assertion_refused"],
      )
    }).pipe(Effect.provide(testLayer)),
  )
})

describe("the re-sign of a version signed before phase 4", () => {
  const acme: Policy = defaultPolicy(["acme"])

  it.effect("the policy page says it needs re-signing until the vault page signs it once", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const sql = yield* SqlClient.SqlClient
      const policy = Result.getOrThrow(canonicalJson(acme))
      const change = Result.getOrThrow(
        canonicalJson({ base: null, kind: "policy.version", nonce: "AAAAAAAAAAAAAAAAAAAAAA", policy: acme, proposal: null }),
      )
      // A version a gate passkey signed: no signer key beside it.
      yield* sql`INSERT INTO policy_versions (version, policy, change, signed_by, signature, created_at)
                 VALUES (1, ${policy}, ${change}, 'old-gate-passkey', '{"id":"old"}', 0)`
      const inForce = () => browser.get(getPolicy, "/api/policy").pipe(Effect.flatMap(decode(PolicyInForce)))
      assert.isTrue((yield* inForce()).needsResign)

      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { base: 1, policy: acme })
      const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(draft)
      const begun = yield* vaultCall("policy.begin", { draft_id: draftId }).pipe(Effect.flatMap(decode(ModelOf)))
      assert.deepStrictEqual(begun.model.base, { version: 1, assertion: null })
      assert.deepStrictEqual(begun.model.context.map((c) => c.label), ["Re-sign"])
      const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
      const signed = yield* vaultCall("policy.finish", { ceremony_id: begun.ceremony_id, confirm_loosening: false, assertion })
      assert.strictEqual(signed.status, 200)
      const after = yield* inForce()
      assert.deepStrictEqual([after.version, after.needsResign], [2, false])

      // The next version's model carries the re-signed version and its assertion for the page to verify.
      const next = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { base: 2, policy: acme })
      const nextId = (yield* decode(Schema.Struct({ draftId: Schema.String }))(next)).draftId
      const nextModel = yield* vaultCall("policy.begin", { draft_id: nextId }).pipe(Effect.flatMap(decode(ModelOf)))
      assert.strictEqual(nextModel.model.base?.version, 2)
      assert.isNotNull(nextModel.model.base?.assertion)
      assert.deepStrictEqual(nextModel.model.context, [])
    }).pipe(Effect.provide(testLayer)),
  )
})

describe("loophole warnings in the policy ceremony (C36)", () => {
  const acme: Policy = defaultPolicy(["acme"])

  it.effect("a loosening that allows a marked action carries an unsigned danger line; others carry none", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const first = yield* signPolicy(browser, phone, { base: null, policy: acme, confirmLoosening: true })
      assert.strictEqual(first.status, 200)
      const bot: Policy["rules"][number] = { action: "bot.invoke", repo: "acme/web", when: { bot: "@coderabbitai" }, mode: "allow" }
      const merge: Policy["rules"][number] = { action: "pr.merge", repo: "acme/web", mode: "allow" }
      const beginWith = (rules: Policy["rules"]) =>
        Effect.gen(function* () {
          const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { base: 1, policy: { ...acme, rules: [...acme.rules, ...rules] } })
          const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(draft)
          return yield* vaultCall("policy.begin", { draft_id: draftId }).pipe(Effect.flatMap(decode(ModelOf)))
        })
      const marked = yield* beginWith([bot, merge])
      assert.deepStrictEqual(
        marked.model.context.map((c) => [c.label, c.tone]),
        [["Loophole warning: bot.invoke on acme/web (bot @coderabbitai): ask → allow", "danger"]],
      )
      assert.include(marked.model.context[0]?.text ?? "", "The bot acts with its own token and the repo's secrets")
      assert.include(marked.model.context[0]?.text ?? "", "Narrower: Name the bot and the exact command")
      // Unsigned: the change the passkey signs holds no warning.
      assert.notInclude(marked.model.signed.change, "Loophole")
      const unmarked = yield* beginWith([merge])
      assert.deepStrictEqual(unmarked.model.context, [])
    }).pipe(Effect.provide(testLayer)),
  )

  it("past the context bound, the last line counts the warnings left out", () => {
    const loophole = { risk: "Risk.", narrower: "Narrower rule." }
    const many = Array.from({ length: 40 }, (_, i) => ({ change: `change ${i}`, loophole }))
    const lines = loopholeContext(many, 31)
    assert.lengthOf(lines, 31)
    assert.deepStrictEqual(lines[0], { label: "Loophole warning: change 0", text: "Risk. Narrower: Narrower rule.", tone: "danger" })
    assert.deepStrictEqual(lines[30], {
      label: "Loophole warnings",
      text: "10 more changes allow actions with a loophole warning. The review on the policy page shows each one.",
      tone: "danger",
    })
    assert.lengthOf(loopholeContext(many.slice(0, 31), 31), 31)
    assert.deepStrictEqual(loopholeContext(many, 0), [])
  })
})

describe("intent version 3 on the vault page", () => {
  it.effect("the deploy migration expires pending approvals before version 3, and the vault page refuses one", () =>
    Effect.gen(function* () {
      const world = new TestWorld(defaultPolicy(["octo"]))
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "a".repeat(40), title: "t", labels: [] })
      return yield* Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        const held = yield* Effect.forkChild(
          brokerCall({ method: "PUT", url: "https://api.github.com/repos/octo/hello/pulls/12/merge", body: JSON.stringify({ sha: "a".repeat(40) }) }),
        )
        const [id = ""] = yield* pendingApprovals(browser)
        const sql = yield* SqlClient.SqlClient
        // The stored intent as version 2 wrote it: no sentUrl.
        yield* sql`UPDATE approvals SET intent = replace(json_remove(json_set(intent, '$.version', 2), '$.request.sentUrl'), '"bodyHmac":', '"bodySha256":') WHERE id = ${id}`
        assert.deepStrictEqual(refusal(yield* vaultCall("approval.begin", { approval_id: id })), [409, "intent_version"])
        yield* expireBeforeIntentV3(0)
        const record = yield* (yield* ApprovalStore).find(id)
        assert.strictEqual(Option.getOrUndefined(record)?.state._tag, "Expired")
        assert.deepStrictEqual(refusal(yield* vaultCall("approval.begin", { approval_id: id })), [409, "not_pending"])
        assert.deepStrictEqual(refusal(yield* vaultCall("approval.begin", { approval_id: "apr_AAAAAAAAAAAAAAAA" })), [404, "not_found"])
        yield* runOutHold()
        yield* Fiber.join(held)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("C86: the deploy migration expires approvals whose intent names its body by its plain SHA-256, and the vault page refuses one", () =>
    Effect.gen(function* () {
      const world = new TestWorld(defaultPolicy(["octo"]))
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "a".repeat(40), title: "t", labels: [] })
      return yield* Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        const held = yield* Effect.forkChild(
          brokerCall({ method: "PUT", url: "https://api.github.com/repos/octo/hello/pulls/12/merge", body: JSON.stringify({ sha: "a".repeat(40) }) }),
        )
        const [id = ""] = yield* pendingApprovals(browser)
        const sql = yield* SqlClient.SqlClient
        // The stored intent as the gate wrote it before C86; the key keeps its place in canonical order.
        yield* sql`UPDATE approvals SET intent = replace(intent, '"bodyHmac":', '"bodySha256":') WHERE id = ${id}`
        assert.deepStrictEqual(refusal(yield* vaultCall("approval.begin", { approval_id: id })), [409, "intent_version"])
        yield* expireBeforeBodyHmac(0)
        const record = yield* (yield* ApprovalStore).find(id)
        assert.strictEqual(Option.getOrUndefined(record)?.state._tag, "Expired")
        assert.deepStrictEqual(refusal(yield* vaultCall("approval.begin", { approval_id: id })), [409, "not_pending"])
        yield* runOutHold()
        yield* Fiber.join(held)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("an approval names the latest request a retry joined it with", () =>
    Effect.gen(function* () {
      const world = new TestWorld(defaultPolicy(["octo"]))
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "a".repeat(40), title: "t", labels: [] })
      return yield* Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        const request = { method: "PUT", url: "https://api.github.com/repos/octo/hello/pulls/12/merge", body: JSON.stringify({ sha: "a".repeat(40) }) }
        const first = yield* Effect.forkChild(brokerCall(request))
        const [id = ""] = yield* pendingApprovals(browser)
        yield* runOutHold()
        yield* Fiber.join(first)
        const before = Option.getOrThrow(yield* (yield* ApprovalStore).find(id)).requestId
        const second = yield* Effect.forkChild(brokerCall(request))
        yield* runOutHold()
        yield* Fiber.join(second)
        const record = Option.getOrThrow(yield* (yield* ApprovalStore).find(id))
        assert.notStrictEqual(record.requestId, before)
        assert.match(record.requestId, /^req_[A-Za-z0-9_-]{22}$/)
        const begun = yield* vaultCall("approval.begin", { approval_id: id }).pipe(
          Effect.flatMap(decode(Schema.Struct({ model: Schema.Struct({ request_id: Schema.String }) }))),
        )
        assert.strictEqual(begun.model.request_id, record.requestId)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )
})
