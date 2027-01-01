import { createHash } from "node:crypto"
import { defaultPolicy, evaluateAction, grantCapFor, Policy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import {
  begin,
  decode,
  newAuthenticator,
  setUpPhone,
  signPolicy,
  tap,
  TestBrowser,
  testLayer,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { PolicyInForce, PolicyReview } from "../../lib/api"
import { changeLines } from "../../lib/policy-view"
import { sha256Base64Url } from "../crypto"
import { createPolicyDraft, getPolicy, reviewPolicy } from "./handlers"
import { ProposalStore } from "./proposal-store"
import { PolicySource } from "./source"
import { PolicyStore, stripLegacyNoneGrantCaps } from "./store"

const acme = defaultPolicy(["acme"])
const plus = (policy: Policy, ...rules: Policy["rules"]): Policy => ({ ...policy, rules: [...policy.rules, ...rules] })

const inForce = (browser: TestBrowser) =>
  browser.get(getPolicy, "/api/policy").pipe(Effect.flatMap(decode(PolicyInForce)))

/** A signed-in phone with version 1, `acme` listed. */
const firstVersion = Effect.gen(function* () {
  const { browser, phone } = yield* setUpPhone
  const reply = yield* signPolicy(browser, phone, { base: null, policy: acme, confirmLoosening: true })
  assert.deepStrictEqual(reply.body, { version: 1 })
  return { browser, phone }
})

const versionCount = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  return (yield* sql`SELECT version FROM policy_versions`).length
})

describe("policy versions", () => {
  it.effect("the default policy with no listed owners is in force before the first version", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const policy = yield* inForce(browser)
      assert.deepStrictEqual(policy, { gate: "github", gates: ["github", "aws", "gcp", "googleworkspace", "azure", "cloudflare", "railway", "fly", "hetzner", "slack", "ssbroker", "polar", "llm", "mcp", "pg", "ssh"], version: null, policy: defaultPolicy([]), signedAt: null, signedBy: null, signedByName: null, needsResign: false })
      assert.deepStrictEqual(yield* (yield* PolicySource).current, defaultPolicy([]))
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("answers GET /api/policy with cache-control: no-store, so a signed version is never masked by a stale read", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const reply = yield* browser.get(getPolicy, "/api/policy?gate=fly")
      assert.strictEqual(reply.status, 200)
      assert.strictEqual(reply.headers["cache-control"], "no-store")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a passkey signature makes a draft the next version, and the authorizer reads it", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const tighter = plus(acme, { action: "pr.create", repo: "acme/prod", mode: "ask" })
      const reply = yield* signPolicy(browser, phone, { base: 1, policy: tighter })
      assert.deepStrictEqual(reply.body, { version: 2 })
      const current = yield* inForce(browser)
      assert.deepStrictEqual([current.version, current.signedBy, current.signedByName, current.needsResign], [2, phone.credentialIds[0], "phone", false])
      assert.deepStrictEqual(yield* (yield* PolicySource).current, tighter)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("the stored version keeps the canonical policy and a signature over the change", () =>
    Effect.gen(function* () {
      const { phone } = yield* firstVersion
      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`SELECT policy, change, signed_by, signature FROM policy_versions`
      const row = yield* Schema.decodeUnknownEffect(
        Schema.Struct({ policy: Schema.String, change: Schema.String, signed_by: Schema.String, signature: Schema.String }),
      )(rows[0])
      const change = yield* Schema.decodeUnknownEffect(
        Schema.fromJsonString(
          Schema.Struct({
            kind: Schema.String,
            base: Schema.Null,
            policy: Schema.Unknown,
            proposal: Schema.Null,
            nonce: Schema.String,
          }),
        ),
      )(row.change)
      assert.strictEqual(change.kind, "policy.version")
      assert.deepStrictEqual(change.policy, JSON.parse(row.policy))
      assert.deepStrictEqual(JSON.parse(row.policy), acme)
      assert.strictEqual(row.signed_by, phone.credentialIds[0])
      const signature = yield* Schema.decodeUnknownEffect(
        Schema.fromJsonString(Schema.Struct({ response: Schema.Struct({ clientDataJSON: Schema.String }) })),
      )(row.signature)
      const clientData = yield* Schema.decodeUnknownEffect(
        Schema.fromJsonString(Schema.Struct({ challenge: Schema.String })),
      )(Buffer.from(signature.response.clientDataJSON, "base64url").toString())
      assert.strictEqual(clientData.challenge, createHash("sha256").update(row.change).digest("base64url"))
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("review shows loosening changes first and applies nothing", () =>
    Effect.gen(function* () {
      const { browser } = yield* firstVersion
      const draft = plus(
        acme,
        { action: "pr.create", repo: "acme/prod", mode: "ask" },
        { action: "pr.merge", repo: "acme/web", mode: "allow" },
      )
      const review = yield* browser
        .post(reviewPolicy, "/api/policy/review", { base: 1, policy: draft })
        .pipe(Effect.flatMap(decode(PolicyReview)))
      assert.isTrue(review.loosens)
      assert.deepStrictEqual(
        review.diff.modes.map((c) => [c.action, c.repo, c.before, c.after, c.loosens]),
        [
          ["pr.merge", "acme/web", "ask", "allow", true],
          ["pr.create", "acme/prod", "allow", "ask", false],
        ],
      )
      assert.strictEqual((yield* inForce(browser)).version, 1)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a loosening change needs the second confirm", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const loosen = plus(acme, { action: "pr.merge", repo: "acme/web", mode: "allow" })
      const unconfirmed = yield* signPolicy(browser, phone, { base: 1, policy: loosen })
      assert.strictEqual(unconfirmed.status, 409)
      assert.match(JSON.stringify(unconfirmed.body), /Confirm the loosening/)
      for (const policy of [
        { ...acme, owners: ["acme", "other"] },
        { ...acme, gateLabels: [] },
        { ...acme, chatops: [] },
      ]) {
        assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy })).status, 409)
      }
      const tight: Policy = { ...acme, grantCaps: [{ action: "pr.merge", cap: "none" }] }
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: tight })).status, 200)
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 2, policy: acme })).status, 409)
      assert.strictEqual(yield* versionCount, 2)
      const confirmed = yield* signPolicy(browser, phone, { base: 2, policy: loosen, confirmLoosening: true })
      assert.deepStrictEqual(confirmed.body, { version: 3 })
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("C187: a signed policy keeps /gemini matching anywhere until the person signs it as a whole word, which loosens", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const anywhere: Policy = { ...acme, chatops: acme.chatops.map(({ command, action }) => ({ command, action })) }
      assert.deepStrictEqual((yield* signPolicy(browser, phone, { base: null, policy: anywhere, confirmLoosening: true })).body, { version: 1 })
      const gemini = (policy: Policy) => policy.chatops.find((c) => c.command === "/gemini")
      assert.deepStrictEqual(gemini((yield* inForce(browser)).policy), { command: "/gemini", action: "bot.invoke" })
      const review = yield* browser
        .post(reviewPolicy, "/api/policy/review", { base: 1, policy: acme })
        .pipe(Effect.flatMap(decode(PolicyReview)))
      assert.deepStrictEqual(
        changeLines(review.diff).map((line) => [line.text, line.loosens]),
        [["chatops command “/gemini”: bot.invoke, anywhere → bot.invoke, whole word: a “/gemini” inside a longer word, such as a link, no longer counts as bot.invoke", true]],
      )
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: acme })).status, 409)
      assert.deepStrictEqual((yield* signPolicy(browser, phone, { base: 1, policy: acme, confirmLoosening: true })).body, { version: 2 })
      assert.deepStrictEqual(gemini((yield* inForce(browser)).policy), { command: "/gemini", action: "bot.invoke", match: "word" })
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("C17: a first version always needs the loosening confirm, even when it only adopts the defaults and its tokens", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const adopted: Policy = { ...acme, credentials: [{ credential: "github-acme", owner: "acme" }], readCredential: "github-acme" }
      const review = (policy: Policy) =>
        browser.post(reviewPolicy, "/api/policy/review", { base: null, policy }).pipe(Effect.flatMap(decode(PolicyReview)))
      const defaults = yield* review(adopted)
      assert.deepStrictEqual([defaults.loosens, defaults.beyondDefaults, changeLines(defaults.diff)], [false, true, []])

      const beyond = plus(adopted, { action: "pr.merge", repo: "acme/web", mode: "allow" })
      const extra = yield* review(beyond)
      assert.isTrue(extra.loosens)
      assert.deepStrictEqual(
        extra.diff.modes.map((c) => [c.action, c.repo, c.before, c.after]),
        [["pr.merge", "acme/web", "ask", "allow"]],
      )
      assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: beyond })).status, 409)
      const unconfirmed = yield* signPolicy(browser, phone, { base: null, policy: adopted })
      assert.deepStrictEqual([unconfirmed.status, JSON.stringify(unconfirmed.body).includes("loosening_unconfirmed")], [409, true])
      assert.deepStrictEqual((yield* signPolicy(browser, phone, { base: null, policy: adopted, confirmLoosening: true })).body, { version: 1 })
      assert.deepStrictEqual((yield* inForce(browser)).policy, adopted)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a draft made against an older version is refused", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const draft = plus(acme, { action: "pr.create", repo: "acme/prod", mode: "ask" })
      assert.strictEqual((yield* browser.post(reviewPolicy, "/api/policy/review", { base: null, policy: draft })).status, 409)
      assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: draft })).status, 409)
      assert.strictEqual(yield* versionCount, 1)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("of two signatures over one base, only the first applies", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const draft = (policy: Policy) =>
        browser.post(createPolicyDraft, "/api/policy/drafts", { base: 1, policy }).pipe(
          Effect.flatMap(decode(Schema.Struct({ draftId: Schema.String }))),
          Effect.flatMap(({ draftId }) => begin("policy.begin", { draft_id: draftId })),
          Effect.map(Result.getOrThrow),
        )
      const first = yield* draft(plus(acme, { action: "pr.create", repo: "acme/a", mode: "ask" }))
      const second = yield* draft(plus(acme, { action: "pr.create", repo: "acme/b", mode: "ask" }))
      const finish = (begun: typeof first) =>
        tap(phone, sha256Base64Url(begun.model.signed.change)).pipe(
          Effect.flatMap((assertion) =>
            vaultCall("policy.finish", { ceremony_id: begun.ceremony_id, confirm_loosening: false, assertion }),
          ),
        )
      assert.strictEqual((yield* finish(first)).status, 200)
      const late = yield* finish(second)
      assert.deepStrictEqual([late.status, JSON.stringify(late.body).includes("stale_policy")], [409, true])
      assert.strictEqual(yield* versionCount, 2)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("an unsigned change never applies", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const draftId = yield* browser
        .post(createPolicyDraft, "/api/policy/drafts", { base: null, policy: acme })
        .pipe(Effect.flatMap(decode(Schema.Struct({ draftId: Schema.String }))), Effect.map((d) => d.draftId))
      const started = () => begin("policy.begin", { draft_id: draftId }).pipe(Effect.map(Result.getOrThrow))
      const finish = (ceremonyId: string, assertion: unknown) =>
        vaultCall("policy.finish", { ceremony_id: ceremonyId, confirm_loosening: true, assertion })
      const refusal = (reply: { readonly status: number; readonly body: unknown }) => [
        reply.status,
        Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String, message: Schema.String }))(reply.body).error,
      ]

      // An assertion over another challenge.
      const target = yield* started()
      const other = yield* started()
      const misdirected = yield* tap(phone, sha256Base64Url(other.model.signed.change))
      assert.deepStrictEqual(refusal(yield* finish(target.ceremony_id, misdirected)), [403, "assertion_refused"])
      // The failed finish took the ceremony: it cannot be tried again.
      const right = yield* tap(phone, sha256Base64Url(target.model.signed.change))
      assert.deepStrictEqual(refusal(yield* finish(target.ceremony_id, right)), [410, "ceremony_gone"])

      // No user verification.
      const unverified = yield* started()
      phone.userVerified = false
      const presence = yield* tap(phone, sha256Base64Url(unverified.model.signed.change))
      phone.userVerified = true
      assert.deepStrictEqual(refusal(yield* finish(unverified.ceremony_id, presence)), [403, "assertion_refused"])

      // A passkey that is not on the proxy process's list.
      const stranger = yield* started()
      const strangerKey = newAuthenticator()
      yield* Effect.promise(() =>
        strangerKey.create({
          rp: { name: "scro", id: "vault.example" },
          user: { id: "dQ", name: "x", displayName: "x" },
          challenge: "AA",
          pubKeyCredParams: [{ alg: -7, type: "public-key" }],
        }),
      )
      const foreign = yield* Effect.promise(() =>
        strangerKey.get({ challenge: sha256Base64Url(stranger.model.signed.change), rpId: "vault.example" }),
      )
      assert.deepStrictEqual(refusal(yield* finish(stranger.ceremony_id, foreign)), [403, "assertion_refused"])

      // An assertion made on another origin than the vault page, such as the UI origin.
      const elsewhere = yield* started()
      const fromUi = yield* Effect.promise(() =>
        phone.get(
          { challenge: sha256Base64Url(elsewhere.model.signed.change), rpId: "vault.example" },
          { origin: "http://localhost:3000" },
        ),
      )
      assert.deepStrictEqual(refusal(yield* finish(elsewhere.ceremony_id, fromUi)), [403, "assertion_refused"])

      // Without a session no draft is stored.
      const anonymous = yield* new TestBrowser().post(createPolicyDraft, "/api/policy/drafts", { base: null, policy: acme })
      assert.strictEqual(anonymous.status, 401)

      assert.strictEqual(yield* versionCount, 0)
      assert.strictEqual((yield* inForce(browser)).version, null)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("the editor cannot loosen a locked action", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const named = plus(acme, { action: "credential.write", repo: "*", mode: "allow" })
      const refused = yield* signPolicy(browser, phone, { base: 1, policy: named, confirmLoosening: true })
      assert.strictEqual(refused.status, 400)
      assert.match(JSON.stringify(refused.body), /credential\.write is locked/)
      const review = yield* browser.post(reviewPolicy, "/api/policy/review", { base: 1, policy: named })
      assert.strictEqual(review.status, 400)

      const wildcard = plus(acme, { action: "*", repo: "*", mode: "allow" })
      const signed = yield* signPolicy(browser, phone, { base: 1, policy: wildcard, confirmLoosening: true })
      assert.strictEqual(signed.status, 200)
      const decision = evaluateAction(yield* (yield* PolicySource).current, "laptop", {
        action: "credential.write",
        targets: {},
        unresolved: [],
      })
      assert.strictEqual(decision.mode, "deny")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("the editor cannot raise a grant cap above the built-in one", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const wide: unknown = { ...acme, grantCaps: [{ action: "pr.merge", cap: { minutes: 1500, uses: 20 } }] }
      const reply = yield* signPolicy(browser, phone, { base: 1, policy: wide, confirmLoosening: true })
      assert.strictEqual(reply.status, 400)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("reading the policy needs a session", () =>
    Effect.gen(function* () {
      yield* setUpPhone
      assert.strictEqual((yield* new TestBrowser().get(getPolicy, "/api/policy")).status, 401)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("policyBegin warns in red on the vault page when a draft names a credential not in the vault", () => {
    const world = new TestWorld("signed")
    world.proxyCredentials = Option.some([{ id: "github-live", gate: "github", group: "github", label: "" }])
    return Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const draftWithMissing: Policy = {
        ...acme,
        credentials: [{ credential: "github-old", owner: "acme" }],
        readCredential: "github-gone",
      }
      const created = yield* browser
        .post(createPolicyDraft, "/api/policy/drafts", { base: null, policy: draftWithMissing })
        .pipe(Effect.flatMap(decode(Schema.Struct({ draftId: Schema.String }))))
      const reply = yield* vaultCall("policy.begin", { draft_id: created.draftId })
      assert.strictEqual(reply.status, 200)
      const begun = yield* decode(
        Schema.Struct({
          model: Schema.Struct({
            context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })),
          }),
        }),
      )(reply)
      assert.deepInclude(begun.model.context, {
        label: "Read credential",
        text: "github-gone is not in the vault; GitHub lookups will fail.",
        tone: "danger",
      })
      assert.deepInclude(begun.model.context, {
        label: "Token for acme",
        text: "github-old is not in the vault; GitHub lookups and requests for acme will fail.",
        tone: "danger",
      })
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("reads legacy stored policy_versions with timed grantCaps overrides on tag.push, workflow.dispatch, and status.set without crashing while failing closed to none (C-github-grant-scoping)", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const legacyPolicyJson = JSON.stringify({
        ...acme,
        grantCaps: [
          { action: "pr.merge", cap: { minutes: 30, uses: 10 } },
          { action: "tag.push", cap: { minutes: 30, uses: 5 } },
          { action: "workflow.dispatch", cap: { minutes: 15, uses: 3 } },
          { action: "status.set", cap: { minutes: 45, uses: 20 } },
        ],
      })
      const storedChange = '{"legacy":"change"}'
      const storedSignature = '{"legacy":"sig"}'
      yield* sql`INSERT INTO policy_versions ${sql.insert({
        gate: "github",
        version: 1,
        policy: legacyPolicyJson,
        change: storedChange,
        signed_by: "cred-1",
        signature: storedSignature,
        signer_key: null,
        created_at: 1_700_000_000_000,
      })}`

      const store = yield* PolicyStore
      const current = yield* store.current
      assert.strictEqual(current.version, 1)
      assert.strictEqual(current.change, storedChange)
      assert.strictEqual(current.signature, storedSignature)
      assert.deepStrictEqual(current.policy.grantCaps, [{ action: "pr.merge", cap: { minutes: 30, uses: 10 } }])
      assert.strictEqual(grantCapFor(current.policy, "tag.push"), "none")
      assert.strictEqual(grantCapFor(current.policy, "workflow.dispatch"), "none")
      assert.strictEqual(grantCapFor(current.policy, "status.set"), "none")
      assert.deepStrictEqual(grantCapFor(current.policy, "pr.merge"), { minutes: 30, uses: 10 })

      const atV1 = yield* store.atVersion(1)
      assert.isTrue(Option.isSome(atV1))
      if (Option.isSome(atV1)) {
        assert.deepStrictEqual(atV1.value.grantCaps, [{ action: "pr.merge", cap: { minutes: 30, uses: 10 } }])
      }
      const since0 = yield* store.sinceVersion(0)
      assert.strictEqual(since0.length, 1)
      assert.deepStrictEqual(since0[0]?.policy.grantCaps, [{ action: "pr.merge", cap: { minutes: 30, uses: 10 } }])

      // Strict Policy schema still rejects timed overrides on cap-none actions for new signing and proposals.
      assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(Schema.fromJsonString(Policy))(legacyPolicyJson)))

      // Duplicate action names or locked-action timed overrides remain untouched so strict Policy fails closed.
      const duplicateJson = JSON.stringify({
        ...acme,
        grantCaps: [
          { action: "tag.push", cap: { minutes: 30, uses: 5 } },
          { action: "tag.push", cap: { minutes: 15, uses: 2 } },
        ],
      })
      assert.strictEqual(stripLegacyNoneGrantCaps(duplicateJson), duplicateJson)
      const lockedJson = JSON.stringify({
        ...acme,
        grantCaps: [{ action: "repo.delete", cap: { minutes: 10, uses: 1 } }],
      })
      assert.strictEqual(stripLegacyNoneGrantCaps(lockedJson), lockedJson)

      // Stored legacy proposals.policy rows also decode cleanly through ProposalStore.list / find / listByAgent.
      yield* sql`INSERT INTO proposals ${sql.insert({
        id: "prp_legacy0000000001",
        gate: "github",
        agent_id: "laptop",
        instance_id: null,
        reason: "legacy proposal",
        edits: JSON.stringify([{ _tag: "AddOwner", owner: "beta" }]),
        policy: legacyPolicyJson,
        base: 1,
        status: "open",
        version: null,
        created_at: 1_700_000_000_000,
        closed_at: null,
        reject_reason: null,
        applied_edits: null,
      })}`
      const proposals = yield* ProposalStore
      const listed = yield* proposals.list
      assert.strictEqual(listed.length, 1)
      assert.deepStrictEqual(listed[0]?.policy.grantCaps, [{ action: "pr.merge", cap: { minutes: 30, uses: 10 } }])
      const found = yield* proposals.find("prp_legacy0000000001")
      assert.isTrue(Option.isSome(found))
      if (Option.isSome(found)) {
        assert.deepStrictEqual(found.value.policy.grantCaps, [{ action: "pr.merge", cap: { minutes: 30, uses: 10 } }])
      }
      const byAgent = yield* proposals.listByAgent("laptop")
      assert.strictEqual(byAgent.length, 1)
      assert.deepStrictEqual(byAgent[0]?.policy.grantCaps, [{ action: "pr.merge", cap: { minutes: 30, uses: 10 } }])
    }).pipe(Effect.provide(testLayer)),
  )
})
