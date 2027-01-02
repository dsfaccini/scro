/**
 * The SSH gate end to end inside the gate process: the proxy process's call,
 * the vault page's ceremony with a software passkey, and the proof the allow
 * carries back.
 */
import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import {
  actionDigestFromAction,
  actionRequestCommitment,
  ActionV1,
  ActionV1Decision,
  actionPermitHash,
  bodyHmac,
  canonicalJson,
  challengeDigest,
  parseCanonicalJson,
} from "@scro/core"
import { classifySshActionV1, sshDefaultPolicy, type SshPolicy } from "@scro/core/ssh"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Duration, Effect, Fiber, Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  approvalDetail,
  approve,
  begin,
  brokerSecret,
  enroll,
  holding,
  newAuthenticator,
  setUp,
  settle,
  signDraft,
  tap,
  TestBrowser,
  TestVault,
  vaultCall,
} from "../../../test/harness"
import { ask, facts, held, login, pendingId, post, sha, target, world } from "../../../test/ssh-login"
import { chooseRoute, denyApprovalRoute } from "../approvals/handlers"
import { bodyKey } from "../crypto"
import { createPolicyDraft } from "../policy/handlers"
import { sshGate } from "../ssh/gate"
import { sshStores } from "../ssh/pages"
import { ActionExecutions } from "./action-executions"
import { actionOutcome } from "./authorize-action"

const ready = Effect.gen(function* () {
  const browser = new TestBrowser()
  const passkey = newAuthenticator()
  const reply = yield* setUp(browser, passkey)
  assert.strictEqual(reply.status, 200)
  return { browser, passkey }
})

/** A passkey the scro app on a paired iPhone holds. */
const iphone = Effect.gen(function* () {
  const passkey = newAuthenticator()
  const listed = yield* enroll(passkey)
  const { passkeys } = yield* TestVault
  passkeys.splice(passkeys.indexOf(listed), 1, { ...listed, app: true })
  return passkey
})

const signSshPolicy = (browser: TestBrowser, passkey: ReturnType<typeof newAuthenticator>, policy: SshPolicy) =>
  Effect.gen(function* () {
    const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "ssh", base: null, policy })
    assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
    const signed = yield* signDraft(passkey, draft, true)
    assert.strictEqual(signed.status, 200, JSON.stringify(signed.body))
  })

const ClientData = Schema.fromJsonString(Schema.Struct({ challenge: Schema.String }))
const Assertion = Schema.Struct({ response: Schema.Struct({ clientDataJSON: Schema.String }) })

/** Checks an allow the way the proxy process does: the passkey signed these texts over this login's nonce. */
const assertProof = (action: ActionV1, decision: ActionV1Decision) =>
  Effect.gen(function* () {
    const { proof } = decision
    if (proof === undefined || action.ssh_nonce === undefined) return assert.fail(`no proof: ${JSON.stringify(decision)}`)
    const digest = yield* challengeDigest({
      intent: Result.getOrThrow(parseCanonicalJson(proof.intent_text)),
      grantScope: Result.getOrThrow(parseCanonicalJson(proof.grant_text)),
      nonce: Result.getOrThrow(Base64Url.decode(action.ssh_nonce)),
    }).pipe(Effect.orDie)
    const assertion = Schema.decodeUnknownSync(Assertion)(proof.assertion)
    const clientData = Schema.decodeUnknownSync(ClientData)(Buffer.from(assertion.response.clientDataJSON, "base64url").toString("utf8"))
    assert.strictEqual(clientData.challenge, Base64Url.encode(digest))

    const { peer_hint: _hint, ...signed } = action
    const bodyHash = yield* bodyHmac(bodyKey(brokerSecret), sha(Result.getOrThrow(canonicalJson(signed))))
    const intent = Schema.decodeUnknownSync(
      Schema.Struct({
        gate: Schema.String,
        request: Schema.Struct({ url: Schema.String, sentUrl: Schema.String, bodyHmac: Schema.String }),
        actions: Schema.Array(Schema.Struct({ action: Schema.String, dataSha256: Schema.String, requestCommitment: Schema.String })),
        facts: Schema.Unknown,
      }),
    )(Result.getOrThrow(parseCanonicalJson(proof.intent_text)))
    assert.strictEqual(intent.gate, "ssh")
    assert.strictEqual(intent.request.url, "https://ssh.scro.agent/v1/sign")
    assert.strictEqual(intent.request.sentUrl, intent.request.url)
    assert.strictEqual(intent.request.bodyHmac, bodyHash)
    assert.deepStrictEqual(intent.actions, [
      { action: action.operation.operation_id, dataSha256: action.state.op_sha256, requestCommitment: action.state.request_commitment },
    ])
    assert.deepStrictEqual(intent.facts, facts)
  })

describe("an SSH login the person approves", () => {
  it.effect("answers with the proof the proxy process verifies, once, and keeps its receipt", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      const { action, call, approvalId } = yield* held({ hint: "/usr/bin/git fetch --token=hunter2" })
      assert.strictEqual((yield* approve(browser, passkey, approvalId)).status, 200)
      const decision = yield* Fiber.join(call)
      assert.strictEqual(decision.decision, "allow")
      assert.strictEqual(decision.approval_id, approvalId)
      assert.isUndefined(decision.grant_id)
      assert.strictEqual(decision.proof?.grant_text, "null")
      yield* assertProof(action, decision)
      assert.strictEqual(
        decision.permit_hash,
        yield* actionPermitHash(action.operation.action_id, "deploy-key", "a".repeat(32), 0, action.state.request_commitment),
      )

      const executions = yield* ActionExecutions
      assert.deepInclude((yield* executions.listRecent(10))[0], { gate: "ssh", state: "dispatched", approval_id: approvalId, resource_ref: "ssh_target:build-box" })
      const outcome = yield* actionOutcome(
        post({ schema: "action.v1.outcome", action_id: action.operation.action_id, request_id: action.operation.request_id, state: "succeeded", duration_ms: 5 }),
      )
      assert.strictEqual(outcome.status, 200)
      assert.strictEqual((yield* executions.listRecent(10))[0]?.state, "succeeded")

      const again = yield* Effect.forkChild(ask(yield* login()))
      yield* holding(1)
      assert.notStrictEqual(yield* pendingId, approvalId, "a second login needs an approval of its own")
      yield* Fiber.interrupt(again)
    }).pipe(Effect.provide(world())),
  )

  it.effect("shows the program that asked and stores nothing of it", () =>
    Effect.gen(function* () {
      yield* ready
      const { call, approvalId } = yield* held({ hint: "/usr/bin/git fetch --token=hunter2" })
      const begun = yield* begin("approval.begin", { approval_id: approvalId })
      if (Result.isFailure(begun)) return assert.fail(JSON.stringify(begun.failure.body))
      const shown = begun.success.model.context.filter((l) => l.label === "Unverified client command hint")
      assert.deepStrictEqual(shown, [{ label: "Unverified client command hint", text: "git", tone: "warning" }])
      const sql = yield* SqlClient.SqlClient
      const stored = JSON.stringify([yield* sql`SELECT * FROM approvals`, yield* sql`SELECT * FROM audit`])
      assert.notInclude(stored, "hunter2")
      assert.notInclude(stored, "git fetch")
      yield* Fiber.interrupt(call)
    }).pipe(Effect.provide(world())),
  )

  it.effect("uses a grant only when the proxy process says it verified it", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      const first = yield* held()
      assert.strictEqual((yield* approve(browser, passkey, first.approvalId, { minutes: 60, uses: 2, width: "login" })).status, 200)
      const granted = yield* Fiber.join(first.call)
      yield* assertProof(first.action, granted)
      const grantId = granted.grant_id
      if (grantId === undefined) return assert.fail("the allow names no grant")

      const unverified = yield* held({ grants: ["gr_other"] })
      yield* Fiber.interrupt(unverified.call)

      const covered = yield* ask(yield* login({ grants: [grantId] }))
      assert.strictEqual(covered.decision, "allow")
      assert.strictEqual(covered.grant_id, grantId)
      assert.isUndefined(covered.proof)

      // After login #1 (tap) and login #2 (grant), the uses: 2 grant is exhausted in Gate SQLite too (matching proxy RAM).
      const liveAfterTwo = yield* (yield* sshStores.grants).live(yield* Clock.currentTimeMillis)
      assert.isEmpty(liveAfterTwo, "exhausted uses: 2 SSH grant must not remain active in Gate SQLite")

      // Login #3 requires a fresh approval even if the caller still passes the exhausted grant id.
      const third = yield* held({ grants: [grantId] })
      yield* Fiber.interrupt(third.call)

      // A stranger's host never rides the grant.
      const stranger = yield* held({ unknownHost: true, grants: [grantId] })
      yield* Fiber.interrupt(stranger.call)
    }).pipe(Effect.provide(world())),
  )

  it.effect("counts login #1 against a uses: 1 SSH grant so no ghost grant remains and siblings are not settled", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      const first = yield* held()
      const sibling = yield* Effect.forkChild(ask(yield* login()))
      yield* holding(2)
      assert.strictEqual((yield* approve(browser, passkey, first.approvalId, { minutes: 60, uses: 1, width: "login" })).status, 200)
      const granted = yield* Fiber.join(first.call)
      assert.strictEqual(granted.decision, "allow")
      assert.isDefined(granted.grant_id)
      yield* assertProof(first.action, granted)

      // No active ghost grant remains in Gate SQLite.
      const live = yield* (yield* sshStores.grants).live(yield* Clock.currentTimeMillis)
      assert.isEmpty(live, "uses: 1 SSH grant must be exhausted immediately after login #1")

      // Sibling waiting login stays pending rather than falsely settling with 409 settled.
      const pending = yield* (yield* sshStores.approvals).listPending
      assert.strictEqual(pending.length, 1)
      yield* Fiber.interrupt(sibling)
    }).pipe(Effect.provide(world())),
  )

  it.effect("tells a login that waited beside the granted one to run again", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      const first = yield* held()
      const second = yield* Effect.forkChild(ask(yield* login()))
      yield* holding(2)
      const chosen = { minutes: 60, uses: 5, width: "login" }
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: first.approvalId, chosen })).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: first.approvalId })
      if (Result.isFailure(begun)) return assert.fail(JSON.stringify(begun.failure.body))
      const labels = begun.success.model.context.map((line) => line.label).join()
      assert.include(labels, "once the agent runs it again")
      assert.notInclude(labels, "lets through")
      assert.strictEqual((yield* approve(browser, passkey, first.approvalId, chosen)).status, 200)
      assert.strictEqual((yield* Fiber.join(first.call)).decision, "allow")
      const settled = yield* Fiber.join(second)
      assert.deepInclude(settled, { decision: "deny", reason: "settled", status: 409 })
    }).pipe(Effect.provide(world())),
  )

  it.effect("shows the signed audience on group-scoped vs machine-wide SSH grant receipts", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      const groupId = "fw:AAECAwQFBgc:g_build1"
      const groupFirst = yield* held({ instanceId: `${groupId}/m_1` })
      const groupSecond = yield* Effect.forkChild(ask(yield* login({ instanceId: `${groupId}/m_2` })))
      yield* holding(2)
      const groupPending = yield* (yield* sshStores.approvals).listPending
      const groupSecondId = groupPending.find((r) => r.id !== groupFirst.approvalId)?.id
      if (groupSecondId === undefined) return assert.fail("missing second group approval")
      assert.strictEqual(
        (yield* approve(
          browser,
          passkey,
          groupFirst.approvalId,
          { minutes: 60, uses: 5, width: "login", groupId },
          { clientCapabilities: ["choice_cap_v1", "grant_group_v1"] },
        )).status,
        200,
      )
      assert.strictEqual((yield* Fiber.join(groupFirst.call)).decision, "allow")
      assert.deepInclude(yield* Fiber.join(groupSecond), { decision: "deny", reason: "settled", status: 409 })

      const groupDetail = yield* approvalDetail(browser, groupFirst.approvalId)
      const groupSettledDetail = yield* approvalDetail(browser, groupSecondId)
      assert.strictEqual(groupDetail.grant?.reach, "log in to build-box as deploy with deploy-key in session group g_build1")
      assert.strictEqual(groupSettledDetail.settledBy, "you allowed it for now: laptop may log in to build-box as deploy with deploy-key in session group g_build1")

      // Machine-wide grant receipt omits any session group qualifier.
      const machineFirst = yield* held({ instanceId: "fw:AAECAwQFBgc:g_other1/m_1" })
      assert.strictEqual(
        (yield* approve(
          browser,
          passkey,
          machineFirst.approvalId,
          { minutes: 60, uses: 5, width: "login" },
          { clientCapabilities: ["choice_cap_v1", "grant_group_v1"] },
        )).status,
        200,
      )
      assert.strictEqual((yield* Fiber.join(machineFirst.call)).decision, "allow")
      const machineDetail = yield* approvalDetail(browser, machineFirst.approvalId)
      assert.strictEqual(machineDetail.grant?.reach, "log in to build-box as deploy with deploy-key")
    }).pipe(Effect.provide(world())),
  )
})

describe("an SSH approval and its login", () => {
  it.effect("ends with the hold, and its ceremony then refuses", () =>
    Effect.gen(function* () {
      const { passkey } = yield* ready
      const { call, approvalId } = yield* held()
      const begun = yield* begin("approval.begin", { approval_id: approvalId })
      if (Result.isFailure(begun)) return assert.fail(JSON.stringify(begun.failure.body))
      yield* settle
      yield* TestClock.adjust(Duration.millis(sshGate.module.holdMillis))
      const decision = yield* Fiber.join(call)
      assert.deepInclude(decision, { decision: "deny", reason: "not_approved_in_time" })
      const record = yield* (yield* sshStores.approvals).find(approvalId)
      assert.strictEqual(Option.getOrUndefined(record)?.state._tag, "Expired")
      const { signed } = begun.success.model
      const digest = yield* challengeDigest({
        intent: Result.getOrThrow(parseCanonicalJson(signed.change)),
        grantScope: null,
        nonce: Result.getOrThrow(Base64Url.decode(signed.nonce)),
      }).pipe(Effect.orDie)
      const assertion = yield* tap(passkey, Base64Url.encode(digest))
      const late = yield* vaultCall("approval.finish", { ceremony_id: begun.success.ceremony_id, grant: null, assertion })
      assert.deepInclude(late.body, { error: "not_pending" })
      assert.isTrue(Result.isFailure(yield* begin("approval.begin", { approval_id: approvalId })))
    }).pipe(Effect.provide(world())),
  )

  it.effect("ends when the SSH client goes away", () =>
    Effect.gen(function* () {
      yield* ready
      const client = new AbortController()
      const { call, approvalId } = yield* held({}, client.signal)
      client.abort()
      assert.strictEqual((yield* Fiber.join(call)).decision, "deny")
      const record = yield* (yield* sshStores.approvals).find(approvalId)
      assert.strictEqual(Option.getOrUndefined(record)?.state._tag, "Expired")
    }).pipe(Effect.provide(world())),
  )

  it.effect("is never signed in a group or a batch", () =>
    Effect.gen(function* () {
      yield* ready
      const first = yield* held()
      const second = yield* Effect.forkChild(ask(yield* login()))
      yield* holding(2)
      const ids = (yield* (yield* sshStores.approvals).listPending).map((r) => r.id)
      assert.strictEqual(ids.length, 2)
      for (const mode of ["group", "batch"]) {
        const reply = yield* vaultCall("approvals.begin", { approval_ids: ids, mode })
        assert.notStrictEqual(reply.status, 200, mode)
      }
      yield* Fiber.interrupt(first.call)
      yield* Fiber.interrupt(second)
    }).pipe(Effect.provide(world())),
  )

  it.effect("the person's deny stands for the next login like it", () =>
    Effect.gen(function* () {
      const { browser } = yield* ready
      const { call, approvalId } = yield* held()
      const reply = yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId, reason: "not today", standing: true })
      assert.strictEqual(reply.status, 200, JSON.stringify(reply.body))
      const denied = yield* Fiber.join(call)
      assert.deepInclude(denied, { decision: "deny", reason: "denied_by_person" })
      assert.include(denied.message ?? "", "not today")
      assert.deepInclude(yield* ask(yield* login()), { decision: "deny", reason: "denied_by_person", approval_id: approvalId })
    }).pipe(Effect.provide(world())),
  )
})

describe("who may approve an SSH login", () => {
  it.effect("is the iPhone once one is paired", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      const phone = yield* iphone
      const { action, call, approvalId } = yield* held()
      const refused = yield* approve(browser, passkey, approvalId)
      assert.strictEqual(refused.status, 403)
      assert.include(JSON.stringify(refused.body), "iPhone")
      assert.strictEqual((yield* approve(browser, phone, approvalId)).status, 200)
      yield* assertProof(action, yield* Fiber.join(call))
    }).pipe(Effect.provide(world())),
  )

  it.effect("is nobody else when the policy or the target requires it", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      yield* signSshPolicy(browser, passkey, { ...sshDefaultPolicy, approverRequirement: "ios_required" })
      const { call, approvalId } = yield* held()
      assert.strictEqual((yield* approve(browser, passkey, approvalId)).status, 403)
      yield* Fiber.interrupt(call)
    }).pipe(Effect.provide(world())),
  )
})

describe("an SSH login under the proxy process's approver floor", () => {
  it.effect("says before the tap that only the iPhone may approve, and takes no other passkey", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      const phone = yield* iphone
      yield* signSshPolicy(browser, passkey, { ...sshDefaultPolicy, approverRequirement: "any_passkey" })
      const { action, call, approvalId } = yield* held({ requirement: "any_passkey", floor: "ios_required" })
      const begun = yield* begin("approval.begin", { approval_id: approvalId })
      if (Result.isFailure(begun)) return assert.fail(JSON.stringify(begun.failure.body))
      assert.include(begun.success.model.context.map((line) => line.label), "Approve on your iPhone")
      assert.strictEqual((yield* approve(browser, passkey, approvalId)).status, 403)
      assert.strictEqual((yield* approve(browser, phone, approvalId)).status, 200)
      yield* assertProof(action, yield* Fiber.join(call))
    }).pipe(Effect.provide(world(() => Option.some([{ ...target, approver_requirement: "any_passkey" }])))),
  )
})

describe("the call the proxy process sends", () => {
  it.effect("reads as its own vector does, for an IPv6 target under an approver floor", () =>
    Effect.gen(function* () {
      const file = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1_ssh.json")
      const Vector = Schema.fromJsonString(Schema.Struct({ seam_secret: Schema.String, action: ActionV1 }))
      const { action, seam_secret } = Schema.decodeUnknownSync(Vector, { onExcessProperty: "error" })(readFileSync(file, "utf8"))
      assert.strictEqual(action.identity.endpoint_host_port_db, "[2001:db8::7]:2222")
      assert.strictEqual(yield* actionRequestCommitment(seam_secret, yield* actionDigestFromAction(action)), action.state.request_commitment)
      const call = classifySshActionV1(action)
      if (Result.isFailure(call)) return assert.fail(call.failure)
      assert.deepInclude(call.success, { action: "ssh.connect", targetId: "web", approverRequirement: "ios_if_paired", approverFloor: "ios_required" })
      assert.include(call.success.facts.map((f) => f.value), "[2001:db8::7]:2222")
    }),
  )
})

describe("an SSH login the gate refuses at once", () => {
  it.effect("is a forwarded one, one the policy denies, or one whose target moved", () =>
    Effect.gen(function* () {
      const { browser, passkey } = yield* ready
      assert.deepInclude(yield* ask(yield* login({ forwarded: true })), { decision: "deny", reason: "policy", status: 403 })
      assert.deepInclude(yield* ask(yield* login({ revision: 2 })), { decision: "deny", reason: "target_changed" })
      assert.deepInclude(yield* ask(yield* login({ requirement: "any_passkey" })), { decision: "deny", reason: "target_changed" })
      yield* signSshPolicy(browser, passkey, {
        ...sshDefaultPolicy,
        rules: [...sshDefaultPolicy.rules, { action: "ssh.connect", target: "build-*", mode: "deny" }],
      })
      assert.deepInclude(yield* ask(yield* login()), { decision: "deny", reason: "policy" })
    }).pipe(Effect.provide(world())),
  )

  it.effect("is any login while the targets cannot be read", () =>
    Effect.gen(function* () {
      yield* ready
      assert.deepInclude(yield* ask(yield* login()), { decision: "deny", reason: "targets_unavailable", status: 503 })
    }).pipe(Effect.provide(world(() => Option.none()))),
  )

  it.effect("is one with no nonce, a changed body, or SSH members on another gate's call", () =>
    Effect.gen(function* () {
      yield* ready
      const action = yield* login()
      const { ssh_nonce: _nonce, ...noNonce } = action
      assert.strictEqual((yield* ask(noNonce)).status, 400)
      const moved = { ...action, operation: { ...action.operation, display_args: { ...action.operation.display_args, remote_user: "root" } } }
      assert.strictEqual((yield* ask(moved)).reason, "bad_commitment")
      const { gate: _gate, ...noGate } = action
      assert.strictEqual((yield* ask(noGate)).reason, "malformed")
      assert.strictEqual((yield* ask({ ...action, ssh_nonce: "short" })).status, 400)
    }).pipe(Effect.provide(world())),
  )
})
