import { assert, describe, it } from "@effect/vitest"
import { approvalDeadline, messageRetentionAfterEndMs, maxConversationLifetimeMs, pendingTtlMs, transition } from "@scro/core"
import { Clock, Deferred, Effect, Fiber, Layer, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { sqliteLayer } from "../db/sqlite"
import { type Notice, Notifier } from "../notify/notifier"
import { PersonSettings } from "../person-settings"
import {
  agentAck,
  attachAgentNote,
  commitAgentReply,
  expireTimedOutTurns,
  personAsk,
  personCancelAsk,
  purgeExpiredComms,
  readCommsSnapshot,
  recordApprovalCreateComms,
  resolveIncomingAgentNote,
  stageAgentNote,
} from "./comms"
import { ApprovalSignals } from "./signals"

const makeLayer = () => {
  const notices: Array<Notice> = []
  const notifierLayer = Layer.succeed(
    Notifier,
    Notifier.of({
      notify: (n) =>
        Effect.sync(() => {
          notices.push(n)
        }),
      notifyDevice: () => Effect.void,
    }),
  )
  const dbLayer = sqliteLayer(":memory:")
  const layer = Layer.mergeAll(
    ApprovalSignals.layer,
    notifierLayer,
    PersonSettings.layer.pipe(Layer.provide(dbLayer)),
    dbLayer,
  )
  return { layer, notices }
}

const seedApproval = (id: string, agentId: string, instanceId: string | null, now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`
      INSERT INTO approvals (id, gate, agent_id, instance_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
      VALUES (${id}, 'github', ${agentId}, ${instanceId}, ${`fp_${id}`}, 'delete repo', '{}', ${`req_${id}`}, 'pending', ${JSON.stringify({ _tag: "Pending", createdAt: now })}, ${now + 3_600_000}, ${now})
    `
  })

describe("approval comms backend", () => {
  it.effect("stages and resolves notes strictly scoped to agent + instance", () => {
    const { layer } = makeLayer()
    return Effect.gen(function* () {
      const staged = yield* stageAgentNote({
        agentId: "laptop",
        instanceId: "s1",
        note: "Cleaning up merged preview fork.",
      })
      assert.isTrue(staged.token.startsWith("ntk_"))
      // Wrong instance must not consume the staged note.
      const wrong = yield* resolveIncomingAgentNote({
        agentId: "laptop",
        instanceId: "s2",
        rawNote: staged.token,
      })
      assert.strictEqual(wrong.note, null)
      assert.strictEqual(wrong.warning, "staged_note_not_found")
      // Right owner consumes it once.
      const ok = yield* resolveIncomingAgentNote({
        agentId: "laptop",
        instanceId: "s1",
        rawNote: staged.token,
      })
      assert.strictEqual(ok.note, "Cleaning up merged preview fork.")
      // Replay fails.
      const replay = yield* resolveIncomingAgentNote({
        agentId: "laptop",
        instanceId: "s1",
        rawNote: staged.token,
      })
      assert.strictEqual(replay.note, null)
    }).pipe(Effect.provide(layer))
  })

  it.effect("rejects secrets, links, and notes when disabled (422)", () => {
    const { layer } = makeLayer()
    return Effect.gen(function* () {
      const secretErr = yield* Effect.flip(
        stageAgentNote({ agentId: "laptop", instanceId: null, note: "token ghp_1234567890abcdef123456" }),
      )
      assert.strictEqual(secretErr.status, 422)
      assert.strictEqual(secretErr.code, "secret_detected")

      const linkErr = yield* Effect.flip(
        stageAgentNote({ agentId: "laptop", instanceId: null, note: "open https://evil.example.com" }),
      )
      assert.strictEqual(linkErr.status, 422)
      assert.strictEqual(linkErr.code, "link_blocked")

      const settings = yield* PersonSettings
      yield* settings.setAgentNoteMaxChars(0)
      const disabledErr = yield* Effect.flip(
        attachAgentNote({ approvalId: "apr_1", agentId: "laptop", instanceId: null, note: "hello" }),
      )
      assert.strictEqual(disabledErr.status, 422)
      assert.strictEqual(disabledErr.code, "agent_notes_disabled")

      const drop = yield* resolveIncomingAgentNote({ agentId: "laptop", instanceId: null, rawNote: "hello" })
      assert.strictEqual(drop.note, null)
      assert.strictEqual(drop.warning, "agent_notes_disabled")
    }).pipe(Effect.provide(layer))
  })

  it.effect("ask releases sibling session holds, ack emits zero push, reply is idempotent and emits pure gate-owned push", () => {
    const { layer, notices } = makeLayer()
    return Effect.gen(function* () {
      const now = Date.now()
      yield* seedApproval("apr_1", "laptop", "sess_a", now)
      yield* seedApproval("apr_2", "laptop", "sess_a", now)
      yield* recordApprovalCreateComms({
        approvalId: "apr_1",
        agentNote: "Initial note",
        replyTimeoutMs: 45_000,
        holdMillis: 90_000,
        now,
      })

      // Write-once `/note` refuses a second note atomically (409).
      const noteDupErr = yield* Effect.flip(
        attachAgentNote({ approvalId: "apr_1", agentId: "laptop", instanceId: "sess_a", note: "Second note" }),
      )
      assert.strictEqual(noteDupErr.status, 409)
      assert.strictEqual(noteDupErr.code, "note_already_set")

      // Cancel / ack outside waiting_for_agent must fail closed (409).
      const cancelIdle = yield* Effect.flip(personCancelAsk({ targetKind: "approval", targetId: "apr_1" }))
      assert.strictEqual(cancelIdle.status, 409)
      const ackIdle = yield* Effect.flip(
        agentAck({ targetKind: "approval", targetId: "apr_1", agentId: "laptop", instanceId: "sess_a" }),
      )
      assert.strictEqual(ackIdle.status, 409)

      const signals = yield* ApprovalSignals
      // Simulate sibling apr_2 held in /v1/authorize on same (laptop, sess_a).
      const listened = yield* signals.nextListen
      const siblingWoken = yield* Deferred.make<void>()
      const holdFiber = yield* Effect.forkChild(
        Effect.scoped(
          Effect.gen(function* () {
            yield* signals.hold("apr_2", { agentId: "laptop", instanceId: "sess_a" })
            const d = yield* signals.listen("apr_2")
            yield* Deferred.await(d)
            yield* Deferred.succeed(siblingWoken, undefined)
          }),
        ),
      )
      yield* Deferred.await(listened)

      const asked = yield* personAsk({
        targetKind: "approval",
        targetId: "apr_1",
        text: "Is\u200b staging-preview-old empty?",
      })
      assert.strictEqual(asked.turnState, "waiting_for_agent")
      assert.strictEqual(asked.question, "Is staging-preview-old empty?")
      // Asking again while already waiting_for_agent fails closed (409).
      const askDupErr = yield* Effect.flip(
        personAsk({ targetKind: "approval", targetId: "apr_1", text: "Second question?" }),
      )
      assert.strictEqual(askDupErr.status, 409)
      // Sibling hold MUST wake immediately without changing sibling turn_state.
      yield* Deferred.await(siblingWoken)
      yield* Fiber.join(holdFiber)
      const sibSnap = yield* readCommsSnapshot("approval", "apr_2")
      assert.strictEqual(sibSnap.turnState, "waiting_for_person")

      // ACK emits ZERO pushes.
      yield* agentAck({
        targetKind: "approval",
        targetId: "apr_1",
        agentId: "laptop",
        instanceId: "sess_a",
        timeoutSeconds: 120,
      })
      assert.strictEqual(notices.length, 0)

      // Reply commits once (idempotent on replyId) and emits pure sanitized gate-owned push with ZERO agent free text.
      const secretFreeReply = "Empty preview fork from merged PR #42."
      const first = yield* commitAgentReply({
        targetKind: "approval",
        targetId: "apr_1",
        agentId: "laptop",
        instanceId: "sess_a",
        replyId: "rid_1",
        message: secretFreeReply,
        summary: "delete repository org/staging-preview-old",
        openUrl: "https://scro.test/approvals/apr_1",
      })
      assert.isTrue(first.created)
      assert.strictEqual(notices.length, 1)
      assert.strictEqual(notices[0]?.body, 'laptop replied on "delete repository org/staging-preview-old"')
      assert.isFalse((notices[0]?.body ?? "").includes(secretFreeReply))
      assert.isFalse((notices[0]?.title ?? "").includes(secretFreeReply))

      // Duplicate replyId is a no-op.
      const dup = yield* commitAgentReply({
        targetKind: "approval",
        targetId: "apr_1",
        agentId: "laptop",
        instanceId: "sess_a",
        replyId: "rid_1",
        message: secretFreeReply,
        summary: "delete repository org/staging-preview-old",
        openUrl: "https://scro.test/approvals/apr_1",
      })
      assert.isFalse(dup.created)
      assert.strictEqual(notices.length, 1)

      // Verify zombie-approval regression: approvals.state JSON keeps extendedUntil in sync with deadline
      // so Approve succeeds past createdAt + pendingTtlMs when conversation refreshed the deadline.
      const sql = yield* SqlClient.SqlClient
      const staleCreated = now - pendingTtlMs - 60_000
      yield* sql`UPDATE approvals SET created_at = ${staleCreated}, state = ${JSON.stringify({ _tag: "Pending", createdAt: staleCreated })}, deadline = ${now + 60_000} WHERE id = 'apr_1'`
      yield* personAsk({ targetKind: "approval", targetId: "apr_1", text: "Final check?" })
      const stateRows = yield* sql`SELECT state, deadline FROM approvals WHERE id = 'apr_1'`.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ state: Schema.String, deadline: Schema.Number })))),
      )
      const parsedState = Schema.decodeUnknownSync(
        Schema.TaggedStruct("Pending", { createdAt: Schema.Number, extendedUntil: Schema.optionalKey(Schema.Number) }),
      )(JSON.parse(stateRows[0]?.state ?? "{}"))
      assert.strictEqual(approvalDeadline(parsedState), stateRows[0]?.deadline)
      const approved = transition(parsedState, { _tag: "Approve", at: now + 1000, grant: null })
      assert.strictEqual(approved._tag, "Success")

      // Cancel works cleanly while waiting_for_agent.
      yield* personAsk({ targetKind: "approval", targetId: "apr_2", text: "Wait?" })
      yield* personCancelAsk({ targetKind: "approval", targetId: "apr_2" })
      const cancelledSnap = yield* readCommsSnapshot("approval", "apr_2")
      assert.strictEqual(cancelledSnap.turnState, "waiting_for_person")

      // Timeout transitions to timed_out while keeping status pending.
      yield* personAsk({ targetKind: "approval", targetId: "apr_2", text: "Still there?" })
      yield* expireTimedOutTurns(now + 120_000)
      const timedOutSnap = yield* readCommsSnapshot("approval", "apr_2")
      assert.strictEqual(timedOutSnap.turnState, "timed_out")

      // Resolve apr_1 and verify 30-day purge removes messages AND clears approvals.agent_note.
      yield* sql`UPDATE approvals SET status = 'approved' WHERE id = 'apr_1'`
      yield* purgeExpiredComms(now)
      yield* purgeExpiredComms(now + messageRetentionAfterEndMs + 1000)
      const remaining = yield* sql`SELECT id FROM approval_messages WHERE target_id = 'apr_1'`.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))),
      )
      assert.strictEqual(remaining.length, 0)
      const noteRows = yield* sql`SELECT agent_note FROM approvals WHERE id = 'apr_1'`.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ agent_note: Schema.NullOr(Schema.String) })))),
      )
      assert.strictEqual(noteRows[0]?.agent_note, null)

      // Verify deadline cap stays <= created_at + 24h.
      assert.isTrue((first.deadline ?? 0) <= now + maxConversationLifetimeMs)

      // Regression: commitAgentReply must NOT self-wake a pre-registered cliWait listener.
      yield* seedApproval("apr_wait", "laptop", "sess_a", now)
      yield* personAsk({ targetKind: "approval", targetId: "apr_wait", text: "Confirm target?" })
      const committedLatch = yield* Deferred.make<void>()
      const waitFiber = yield* Effect.forkChild(
        Effect.scoped(
          Effect.gen(function* () {
            const d = yield* signals.cliWait("apr_wait", { agentId: "laptop", instanceId: "sess_a" })
            const committed = yield* commitAgentReply({
              targetKind: "approval",
              targetId: "apr_wait",
              agentId: "laptop",
              instanceId: "sess_a",
              replyId: "rid_wait_1",
              message: "Confirmed staging target.",
              summary: "delete preview",
              openUrl: "https://scro.test/approvals/apr_wait",
            })
            assert.isTrue(committed.created)
            // Must still be waiting (NOT self-woken by commitAgentReply).
            const immediate = yield* Deferred.poll(d)
            assert.strictEqual(immediate._tag, "None")
            yield* Deferred.succeed(committedLatch, undefined)
            yield* Deferred.await(d)
            return true
          }),
        ),
      )
      yield* Deferred.await(committedLatch)
      assert.isUndefined(waitFiber.pollUnsafe())
      yield* signals.wake("apr_wait")
      assert.isTrue(yield* Fiber.join(waitFiber))

      // Regression: overdue unswept pending approvals cannot be resurrected by ask/reply/ack/cancel/note.
      const clockNow = yield* Clock.currentTimeMillis
      yield* seedApproval("apr_overdue", "laptop", "sess_a", clockNow - 2 * pendingTtlMs)
      yield* sql`UPDATE approvals SET deadline = ${clockNow - 1000} WHERE id = 'apr_overdue'`
      const overdueAsk = yield* Effect.flip(personAsk({ targetKind: "approval", targetId: "apr_overdue", text: "Too late?" }))
      assert.strictEqual(overdueAsk.status, 409)
      assert.strictEqual(overdueAsk.code, "not_pending")
      const overdueNote = yield* Effect.flip(
        attachAgentNote({ approvalId: "apr_overdue", agentId: "laptop", instanceId: "sess_a", note: "Late note" }),
      )
      assert.strictEqual(overdueNote.status, 409)
      assert.strictEqual(overdueNote.code, "not_pending")
    }).pipe(Effect.provide(layer))
  })

  it.effect("rejects agentAck once turn_deadline has elapsed and marks the turn timed_out", () => {
    const { layer } = makeLayer()
    return Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      yield* sql`INSERT INTO approvals (
        id, gate, agent_id, instance_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at,
        turn_state, turn_count, turn_deadline
      ) VALUES (
        'apr_ack_exp', 'github', 'laptop', NULL, 'fp_ack', 's', '{}', 'req_ack', 'pending', '{"_tag":"Pending"}',
        ${now + 60_000}, ${now}, 'waiting_for_agent', 1, ${now - 1}
      )`
      const err = yield* agentAck({
        targetKind: "approval",
        targetId: "apr_ack_exp",
        agentId: "laptop",
        instanceId: null,
        timeoutSeconds: 30,
      }).pipe(Effect.flip)
      assert.strictEqual(err.status, 409)
      assert.strictEqual(err.code, "not_waiting_for_agent")
      const [row] = yield* sql`SELECT turn_state FROM approvals WHERE id = 'apr_ack_exp'`
      assert.strictEqual(Reflect.get(Object(row), "turn_state"), "timed_out")
    }).pipe(Effect.provide(layer))
  })
})
