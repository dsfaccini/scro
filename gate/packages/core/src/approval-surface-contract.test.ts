/**
 * Approval-surface contract test: guards the cross-gate invariants shared
 * by the gate web app, the vault page, and iOS (`RenderModel`).
 *
 * 1. Newly built single-request approvals across all 8 non-GitHub gates emit
 *    zero `loophole:` facts and zero `"Narrower:"` substrings in `sections` or
 *    `context`, while legacy already-pending intents containing a `loophole:`
 *    fact still display it (WYSIWYS).
 * 2. Zero raw `snake_case` wire schema enums appear in rendered finding labels
 *    or text (outside quoted user-supplied names), and every finding sentence
 *    starts with an uppercase letter or quote.
 * 3. Wire `RenderModel` output passes strict `decodeRenderModel` validation
 *    with `Tone` strictly in `info | warning | danger`, zero extra JSON keys,
 *    and every context text `<= renderBounds.text`.
 * 4. Every `ReachChip` across all 8 `reach-words.ts` files is `<= 36` chars
 *    and `<= 3` words for wide verbs, with explicit `scopeDetail` preserving
 *    full coverage.
 * 5. Cloudflare binding grouping, humanization, length bounding, truncation
 *    merging, and severity tiering hold under dense >64 KiB uploads.
 * 6. `decidedTitle` builds plain-English wording from structured action fields
 *    or sentence parts without regex-parsing `summary`.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Base64 } from "effect/encoding"
import { AuthorizeRequest } from "./authorize-request"
import { awsCallActions, awsDefaultPolicy, awsPresenter, awsReachChips, awsReachWords, classifyAwsCall, evaluateAws, gatherAwsIntent } from "./aws"
import { azureFacts, azureFindingText, azurePresenter, azureReachChips, azureReachWords } from "./azure"
import {
  buildCloudflareIntent,
  classifyCloudflareCall,
  cloudflareApprovalContext,
  cloudflareBindingTypeLabel,
  cloudflareDefaultPolicy,
  cloudflareFacts,
  cloudflareGrantOffer,
  type CloudflareIntent,
  cloudflarePresenter,
  cloudflareReachChips,
  cloudflareReachWords,
  evaluateCloudflare,
  findingText as cloudflareFindingText,
  gatherCloudflareIntent,
} from "./cloudflare"
import { utf8 } from "./digest"
import { flyFacts, flyPresenter, flyReachChips, flyReachWords } from "./fly"
import { findingText as flyFindingText } from "./fly/findings"
import { classifyGcpCall, gcpFacts, gcpPresenter, gcpReachChips, gcpReachWords } from "./gcp"
import { workspaceDefaultPolicy, workspaceFacts, workspaceFindingText, workspacePresenter, workspaceReachChips, workspaceReachWords } from "./googleworkspace"
import { canonicalJson } from "./intent"
import { classifyLlmCall, llmFacts, llmPresenter, llmReachChips, llmReachWords } from "./llm"
import { railwayFacts, railwayFindingText, railwayPresenter, railwayReachChips, railwayReachWords } from "./railway"
import { decodeRenderModel, renderBounds, tones } from "./render-model"
import { anyOperation, decidedTitle, maxReachChipLength, maxReachChipWords, reachChipOf, type ReachChip, type ReachPhrase, sentence } from "./sentence"
import { unshownKey, wholeBody } from "./unshown"

const rawWireEnumPattern = /\b(?:kv_namespace|durable_object_namespace|r2_bucket|service_binding|analytics_engine)\b/
const allowedToneSet: ReadonlySet<string> = new Set(tones)
const nonce32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const account = "0123456789abcdef0123456789abcdef"
const A = `https://api.cloudflare.com/client/v4/accounts/${account}`

/** Strips double-quoted user-supplied substrings before checking for raw wire enums. */
const outsideQuotes = (text: string): string => text.replace(/"(?:[^"\\]|\\.)*"/g, '""')

const startsCapitalOrQuote = (text: string): boolean => /^(?:[A-Z]|"|“)/.test(text)

const callOf = (input: {
  readonly method: string
  readonly url: string
  readonly body?: string | undefined
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body_truncated?: boolean | undefined
}): AuthorizeRequest => ({
  request_id: "req_contract0000000000",
  gate: "cloudflare",
  agent_id: "laptop",
  agent_addr: "127.0.0.1",
  credential_ids: ["crd_test"],
  credential_stamps: { crd_test: "0".repeat(32) },
  method: input.method,
  url: input.url,
  headers: input.headers ?? {},
  body_b64: input.body === undefined ? "" : Base64.encode(utf8(input.body)),
  body_sha256: "0".repeat(64),
  body_truncated: input.body_truncated ?? false,
  signing: { service: "s3", region: "us-east-1", service_model: "s3" },
})

const multipartWorkerBody = (metadata: Record<string, unknown>, scriptCode = "export default {}", truncated = false): string => {
  const boundary = "----contract-boundary"
  return [
    `--${boundary}\r\nContent-Disposition: form-data; name="metadata"\r\nContent-Type: application/json\r\n\r\n${JSON.stringify(metadata)}\r\n`,
    `--${boundary}\r\nContent-Disposition: form-data; name="index.js"; filename="index.js"\r\nContent-Type: application/javascript+module\r\n\r\n${scriptCode}`,
    truncated ? "" : `\r\n--${boundary}--\r\n`,
  ].join("")
}

const buildDenseCloudflareDeploy = (input?: {
  readonly bindings?: ReadonlyArray<{ readonly type: string; readonly name: string }>
  readonly kept?: ReadonlyArray<{ readonly type: string; readonly name: string }>
  readonly bodyTruncated?: boolean
  readonly metadataState?: "read" | "partial" | "unread"
  readonly includeBodyNotRead?: boolean
}) =>
  Effect.gen(function* () {
    const bindings = input?.bindings ?? [
      { type: "kv_namespace", name: "SESSIONS_KV" },
      { type: "durable_object_namespace", name: "ROOM_DO" },
      { type: "r2_bucket", name: "UPLOADS_R2" },
      { type: "d1", name: "DB" },
      { type: "secret_text", name: "API_KEY" },
      { type: "secret_text", name: "SESSION_SECRET" },
    ]
    const truncated = input?.bodyTruncated ?? true
    const body = multipartWorkerBody({ main_module: "index.js", bindings }, "export default {}", truncated)
    const call = callOf({
      method: "PUT",
      url: `${A}/workers/scripts/api-staging`,
      body,
      body_truncated: truncated,
      headers: { "content-type": "multipart/form-data; boundary=----contract-boundary" },
    })
    const classified = classifyCloudflareCall(call)
    if (Result.isFailure(classified)) throw new Error(classified.failure.message)
    const callActions = classified.success.actions.map((a) => ({
      ...a,
      unresolved: [] as const,
      lookups: [] as const,
      ...(input?.kept === undefined ? {} : { kept: input.kept }),
    }))
    const decision = evaluateCloudflare(cloudflareDefaultPolicy, { agentId: "laptop", actions: callActions })
    const gathered = yield* gatherCloudflareIntent(call, decision)
    const baseIntent = buildCloudflareIntent({
      call,
      url: call.url,
      decision,
      gathered,
      credential: { id: "crd_test" },
      bodyHmac: "0".repeat(64),
    })
    const extraFacts =
      input?.includeBodyNotRead === true
        ? [
            {
              key: "finding:99:Body not read past 64 KiB",
              label: "Finding: Body not read past 64 KiB",
              value: cloudflareFindingText({ kind: "body-not-read" }).text,
              code: false,
            },
          ]
        : []
    const metadataState = input?.metadataState
    const intent: CloudflareIntent = {
      ...baseIntent,
      actions: baseIntent.actions.map((a) =>
        metadataState === undefined || a.worker === undefined ? a : { ...a, worker: { ...a.worker, metadata: metadataState } },
      ),
      facts: [...baseIntent.facts, ...extraFacts],
    }
    return intent
  })

describe("approval surface contract", () => {
  it.effect("Cloudflare dense >64 KiB Worker deploy groups/humanizes bindings, merges truncation, tiers tones, and passes strict RenderModel", () =>
    Effect.gen(function* () {
      const intent = yield* buildDenseCloudflareDeploy({ bodyTruncated: true })

      // 1. Zero loophole facts and zero "Narrower:" in newly built intent.
      assert.isFalse(intent.facts.some((f) => f.key.startsWith("loophole:")))
      assert.isFalse(intent.facts.some((f) => f.value.includes("Narrower:")))

      const offer = cloudflareGrantOffer(cloudflareDefaultPolicy, intent)
      const view = cloudflarePresenter.approval(intent)
      const context = cloudflareApprovalContext(cloudflareDefaultPolicy, intent, offer)

      // 2. Grouped stores (info) and grouped secrets (warning), never merged.
      const storeLine = context.find((l) => l.label === "Stores")
      const secretLine = context.find((l) => l.label === "Secrets")
      assert.deepStrictEqual(storeLine, {
        label: "Stores",
        text: 'The code can reach 4 stores: "SESSIONS_KV" (KV), "ROOM_DO" (Durable Object), "UPLOADS_R2" (R2), "DB" (D1)',
        tone: "info",
      })
      assert.deepStrictEqual(secretLine, {
        label: "Secrets",
        text: 'The code can read 2 secrets: "API_KEY", "SESSION_SECRET"',
        tone: "warning",
      })

      // 3. Unseen-body + incomplete-metadata merge into one warning line for >64 KiB truncation.
      const uploadCut = context.find((l) => l.label === "Upload cut")
      assert.deepStrictEqual(uploadCut, {
        label: "Upload cut",
        text: "Part of this upload was too large for scro to read. The code may reach more than is listed.",
        tone: "warning",
      })
      assert.isFalse(context.some((l) => l.label === "Not shown here"))
      assert.isFalse(context.some((l) => l.label === "Finding: Bindings not read"))

      // 4. Every individual binding stays in signed intent.facts (and in the view).
      assert.strictEqual(intent.facts.filter((f) => f.label === "Finding: Store binding").length, 4)
      assert.strictEqual(intent.facts.filter((f) => f.label === "Finding: Secret binding").length, 2)

      // 5. No raw snake_case wire enums outside quoted user names, no Narrower:, all sentences capitalized.
      for (const line of context) {
        assert.isTrue(allowedToneSet.has(line.tone), `invalid tone: ${line.tone}`)
        assert.isAtMost(line.text.length, renderBounds.text)
        assert.isFalse(line.text.includes("Narrower:"))
        assert.notMatch(outsideQuotes(line.label), rawWireEnumPattern)
        assert.notMatch(outsideQuotes(line.text), rawWireEnumPattern)
      }
      for (const fact of intent.facts.filter((f) => f.key.startsWith("finding:"))) {
        assert.isTrue(startsCapitalOrQuote(fact.value), `finding must start with capital or quote: ${fact.value}`)
        assert.notMatch(outsideQuotes(fact.label), rawWireEnumPattern)
        assert.notMatch(outsideQuotes(fact.value), rawWireEnumPattern)
      }

      // 6. Strict wire RenderModel validation (iOS compat: no extra keys, tone in info|warning|danger).
      const canonical = canonicalJson(intent)
      if (Result.isFailure(canonical)) return assert.fail(canonical.failure.message)
      const wireModel = {
        v: 1 as const,
        gate: "cloudflare",
        ceremony: "approval" as const,
        request_id: "req_AbCdEfGhIjKlMnOpQrStUv",
        signed: { change: canonical.success, nonce: nonce32 },
        view,
        context,
        grant: offer,
      }
      const decoded = decodeRenderModel(wireModel)
      if (Result.isFailure(decoded)) return assert.fail(decoded.failure)
      assert.isTrue(Result.isSuccess(decoded))
      assert.isFalse(view.some((s) => s.items.some((i) => i.label.includes("Loophole"))))
    }),
  )

  it.effect("Cloudflare kept bindings join grouped lines, >5 shows ', and N more', and long names stay <= 500 chars", () =>
    Effect.gen(function* () {
      const longName = (prefix: string) => `${prefix}_${"X".repeat(140)}`
      const intent = yield* buildDenseCloudflareDeploy({
        bodyTruncated: false,
        bindings: [
          { type: "kv_namespace", name: longName("KV1") },
          { type: "durable_object_namespace", name: longName("DO2") },
          { type: "r2_bucket", name: longName("R23") },
          { type: "d1", name: longName("D14") },
          { type: "queue", name: longName("Q5") },
          { type: "analytics_engine", name: "EXTRA_AE" },
          { type: "secret_text", name: "SEC_1" },
          { type: "secret_text", name: "SEC_2" },
          { type: "secret_text", name: "SEC_3" },
          { type: "secret_text", name: "SEC_4" },
          { type: "secret_text", name: "SEC_5" },
        ],
        kept: [
          { type: "kv_namespace", name: "KEPT_KV" },
          { type: "secret_text", name: "KEPT_SECRET" },
        ],
      })
      const context = cloudflareApprovalContext(cloudflareDefaultPolicy, intent, null)
      const storeLine = context.find((l) => l.label === "Stores")
      const secretLine = context.find((l) => l.label === "Secrets")
      assert.isDefined(storeLine)
      assert.isDefined(secretLine)
      assert.strictEqual(storeLine?.tone, "info")
      assert.strictEqual(secretLine?.tone, "warning")
      assert.isTrue(storeLine?.text.startsWith("The code can reach 7 stores: "))
      assert.isTrue(storeLine?.text.endsWith(", and 2 more"))
      assert.isAtMost(storeLine?.text.length ?? 999, renderBounds.text)
      assert.isTrue(secretLine?.text.startsWith("The code can read 6 secrets: "))
      assert.isTrue(secretLine?.text.endsWith(", and 1 more"))
      assert.isAtMost(secretLine?.text.length ?? 999, renderBounds.text)
      assert.isFalse(context.some((l) => l.label === "Upload cut"))
      // Unknown binding types stay quoted with invisible characters revealed.
      assert.strictEqual(cloudflareBindingTypeLabel("custom\u202ebinding"), '"custom⟨U+202E⟩binding"')
    }),
  )

  it.effect("Cloudflare keeps non-truncation bindings-not-read separate and keeps danger tier on irreversible/public findings", () =>
    Effect.gen(function* () {
      const base = yield* buildDenseCloudflareDeploy({ bodyTruncated: false })
      const nonTruncation: CloudflareIntent = {
        ...base,
        request: { ...base.request, bodyTruncated: false },
        actions: base.actions.map((a) => (a.worker === undefined ? a : { ...a, worker: { ...a.worker, metadata: "unread" } })),
        facts: [
          { key: unshownKey, label: "Not shown here", value: wholeBody, code: false },
          { key: "finding:0:Bindings not read", label: "Finding: Bindings not read", value: cloudflareFindingText({ kind: "bindings-not-read" }).text, code: false },
          { key: "finding:1:Public bucket", label: "Finding: Public bucket", value: cloudflareFindingText({ kind: "r2-public" }).text, code: false },
          { key: "finding:2:Two-factor off", label: "Finding: Two-factor off", value: cloudflareFindingText({ kind: "twofactor-off" }).text, code: false },
          { key: "finding:3:Restore overwrites", label: "Finding: Restore overwrites", value: cloudflareFindingText({ kind: "d1-restore" }).text, code: false },
          { key: "finding:4:Broad Access include", label: "Finding: Broad Access include", value: cloudflareFindingText({ kind: "access-include", include: "everyone" }).text, code: false },
          { key: "finding:5:Route takes the zone", label: "Finding: Route takes the zone", value: cloudflareFindingText({ kind: "route-whole-zone", pattern: "*/*" }).text, code: false },
        ],
      }
      const ctx = cloudflareApprovalContext(cloudflareDefaultPolicy, nonTruncation, null)
      assert.isFalse(ctx.some((l) => l.label === "Upload cut"))
      assert.isTrue(ctx.some((l) => l.label === "Not shown here" && l.tone === "warning"))
      assert.isTrue(ctx.some((l) => l.label === "Finding: Bindings not read" && l.tone === "warning"))
      for (const label of [
        "Finding: Public bucket",
        "Finding: Two-factor off",
        "Finding: Restore overwrites",
        "Finding: Broad Access include",
        "Finding: Route takes the zone",
      ]) {
        assert.isTrue(ctx.some((l) => l.label === label && l.tone === "danger"), `${label} must be danger`)
      }
    }),
  )

  it("all 8 non-GitHub gates keep displaying legacy loophole facts on already-pending intents while emitting zero new loophole facts", () => {
    const legacyFact = { key: "loophole:test.action", label: "Loophole warning: test.action", value: "Legacy risk. Narrower: narrow it.", code: false }
    const baseReq = {
      method: "POST",
      url: "https://example.test/api",
      sentUrl: "https://example.test/api",
      bodyHmac: "0".repeat(64),
      bodyTruncated: false,
    }
    const common = { version: 3 as const, agentId: "laptop", credential: { id: "crd_test" }, actions: [], facts: [legacyFact], agentText: [] }

    const views = [
      ["cloudflare", cloudflarePresenter.approval({ ...common, request: { ...baseReq, operationId: "op" } })],
      ["aws", awsPresenter.approval({ ...common, documents: [], request: { ...baseReq, operation: "PutObject", signing: { service: "s3", region: "us-east-1", service_model: "s3" } } })],
      ["azure", azurePresenter.approval({ ...common, request: baseReq })],
      ["fly", flyPresenter.approval({ ...common, request: { ...baseReq, operationId: "op" } })],
      ["gcp", gcpPresenter.approval({ ...common, request: { ...baseReq, methodId: "m", document: "storage.v1" } })],
      ["llm", llmPresenter.approval({ ...common, request: { ...baseReq, provider: "openai", operationId: "op" } })],
      ["railway", railwayPresenter.approval({ ...common, request: baseReq })],
      ["googleworkspace", workspacePresenter.approval({ ...common, request: { ...baseReq, methodId: "m", document: "gmail.v1" } })],
    ] as const

    for (const [gate, sections] of views) {
      assert.isTrue(
        sections.some((s) => s.items.some((i) => i.ref === "/facts/0/value")),
        `${gate} must still display a legacy signed loophole fact`,
      )
    }

    // Newly constructed facts emit zero loophole facts across all non-GitHub builders.
    assert.isFalse(cloudflareFacts({ operationId: "op", url: "https://api.cloudflare.com/client/v4/test", actions: [], findings: [], lookups: [] }, []).some((f) => f.key.startsWith("loophole:")))
    assert.isFalse(flyFacts("op", [], [{ action: "machine.exec", operationId: "op", org: undefined, app: undefined, resource: undefined, unknown: [], unresolved: [], lookups: [] }]).some((f) => f.key.startsWith("loophole:")))
    assert.isFalse(railwayFacts([], [{ action: "sandbox.exec", field: "f", workspace: undefined, project: undefined, environment: undefined, service: undefined, resource: undefined, unknown: [], unresolved: [], lookups: [] }]).some((f) => f.key.startsWith("loophole:")))
    assert.isFalse(
      azureFacts(callOf({ method: "POST", url: "https://management.azure.com/subscriptions/s" }), {
        url: "https://management.azure.com/subscriptions/s",
        actions: [{ action: "shell.open", operation: "op", rbacOperation: "op", targets: {}, resource: "", unknown: [], unresolved: [] }],
        details: [],
        findings: [],
        shown: [],
        roles: new Map(),
        pendingRoles: [],
        emptiedGroups: [],
      }).some((f) => f.key.startsWith("loophole:")),
    )
    const gcpCall = callOf({ method: "POST", url: "https://storage.googleapis.com/storage/v1/b/b1/o" })
    const gcpClassified = classifyGcpCall(gcpCall)
    if (Result.isSuccess(gcpClassified)) {
      assert.isFalse(gcpFacts(gcpCall, gcpClassified.success, ["object.write"], "redacted").some((f) => f.key.startsWith("loophole:")))
    }
    const llmCall = callOf({
      method: "POST",
      url: "https://api.openai.com/v1/chat/completions",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }] }),
    })
    const llmClassified = classifyLlmCall(llmCall)
    if (Result.isSuccess(llmClassified)) {
      assert.isFalse(llmFacts(llmCall, llmClassified.success, "redacted").some((f) => f.key.startsWith("loophole:")))
    }
    assert.isFalse(
      workspaceFacts(
        callOf({ method: "GET", url: "https://gmail.googleapis.com/gmail/v1/users/me/messages" }),
        {
          document: "gmail.v1",
          method: "gmail.users.messages.send",
          url: "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
          body: { _tag: "None" },
          actions: [{ action: "mail.send", method: "gmail.users.messages.send", resource: "users/me/messages/send", targets: {}, unknown: [], unresolved: [], party: { as: "To", standing: "internal" } }],
          findings: [],
        },
        { mode: "ask", actions: [] },
        workspaceDefaultPolicy,
      ).facts.some((f) => f.key.startsWith("loophole:")),
    )
  })

  it.effect("AWS newly gathered bucket policy intent emits zero loophole facts and capitalizes findings", () =>
    Effect.gen(function* () {
      const policyDoc = JSON.stringify({
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::999999999999:root" }, Action: "s3:GetObject", Resource: "arn:aws:s3:::team-reports/*" }],
      })
      const call = callOf({
        method: "PUT",
        url: "https://team-reports.s3.amazonaws.com/?policy",
        body: policyDoc,
      })
      const classified = classifyAwsCall(call)
      if (Result.isFailure(classified)) return assert.fail(classified.failure.message)
      const actions = awsCallActions(classified.success, "123456789012")
      const decision = evaluateAws(awsDefaultPolicy, { agentId: "laptop", actions })
      const gathered = yield* gatherAwsIntent(call, decision, awsDefaultPolicy)
      assert.isFalse(gathered.facts.some((f) => f.key.startsWith("loophole:")))
      assert.isFalse(gathered.facts.some((f) => f.value.includes("Narrower:")))
      for (const f of gathered.facts.filter((x) => x.key.startsWith("finding:"))) {
        assert.isTrue(startsCapitalOrQuote(f.value), `AWS finding must start with capital or quote: ${f.value}`)
      }
    }),
  )

  it("capitalizes every finding sentence across all providers", () => {
    const samples = [
      cloudflareFindingText({ kind: "body-not-read" }).text,
      cloudflareFindingText({ kind: "bindings-not-read" }).text,
      cloudflareFindingText({ kind: "store-binding", name: "SESSIONS_KV", type: "kv_namespace" }).text,
      cloudflareFindingText({ kind: "secret-binding", name: "API_KEY", type: "secret_text" }).text,
      cloudflareFindingText({ kind: "r2-public" }).text,
      cloudflareFindingText({ kind: "twofactor-off" }).text,
      azureFindingText({ kind: "any-address" }).text,
      azureFindingText({ kind: "data-holder" }).text,
      azureFindingText({ kind: "complete-mode" }).text,
      flyFindingText({ kind: "public-ip", type: "v4" }).text,
      flyFindingText({ kind: "no-snapshots" }).text,
      railwayFindingText({ kind: "redeploys" }).text,
      railwayFindingText({ kind: "authentication-off" }).text,
      railwayFindingText({ kind: "bucket-expiry", bucket: "b", rules: [{ prefix: "", days: 7 }] }).text,
      workspaceFindingText({ kind: "from-other", from: "a@b.test" }).text,
      workspaceFindingText({ kind: "hides-mail" }).text,
      workspaceFindingText({ kind: "guest-emails", mode: "unknown" }).text,
      workspaceFindingText({ kind: "declines-meetings", mode: "unknown" }).text,
      workspaceFindingText({ kind: "mail-unnamed", what: "message", count: 1 }).text,
      workspaceFindingText({ kind: "access-unnamed" }).text,
    ]
    for (const s of samples) {
      assert.isTrue(startsCapitalOrQuote(s), `expected capital or quote start: ${s}`)
      assert.notMatch(outsideQuotes(s), rawWireEnumPattern)
    }
  })

  it("enforces short ReachChip bounds (<= 36 chars, <= 3 words) across all 8 reach-words files", () => {
    const gates: ReadonlyArray<readonly [string, Partial<Readonly<Record<string, ReachPhrase>>>, Partial<Readonly<Record<string, ReachChip>>>]> = [
      ["aws", awsReachWords, awsReachChips],
      ["azure", azureReachWords, azureReachChips],
      ["cloudflare", cloudflareReachWords, cloudflareReachChips],
      ["fly", flyReachWords, flyReachChips],
      ["gcp", gcpReachWords, gcpReachChips],
      ["googleworkspace", workspaceReachWords, workspaceReachChips],
      ["llm", llmReachWords, llmReachChips],
      ["railway", railwayReachWords, railwayReachChips],
    ]
    for (const [gate, words, chips] of gates) {
      for (const [action, phrase] of Object.entries(words)) {
        const override = chips[action]
        const { operation } = anyOperation(action, phrase)
        const needsOverride = operation.trim().length > maxReachChipLength || operation.trim().split(/\s+/).filter(Boolean).length > maxReachChipWords
        if (needsOverride) {
          assert.isDefined(override, `${gate} ${action} exceeds ${maxReachChipLength}c/${maxReachChipWords}w and must define an explicit ReachChip`)
          assert.isDefined(override?.scopeDetail, `${gate} ${action} must define scopeDetail`)
          assert.isTrue(override?.scopeDetail?.endsWith("."), `${gate} ${action} scopeDetail must end with period`)
        }
        const resolved = reachChipOf(action, phrase, override)
        assert.isAbove(resolved.chip.length, 0, `${gate} ${action} chip empty`)
        assert.isAtMost(resolved.chip.length, maxReachChipLength, `${gate} ${action} chip too long: "${resolved.chip}"`)
        assert.isAtMost(
          resolved.chip.trim().split(/\s+/).filter(Boolean).length,
          maxReachChipWords,
          `${gate} ${action} chip has too many words: "${resolved.chip}"`,
        )
      }
    }
    assert.deepStrictEqual(cloudflareReachChips["worker.deploy"], {
      chip: "deploy and manage",
      scopeDetail: "Covers code, settings, triggers, and deleting versions, deployments and previews.",
    })
  })

  it("decidedTitle produces plain English from structured action/parts and falls back to summary only when absent", () => {
    assert.strictEqual(
      decidedTitle({ operation: "deploy", target: "api-staging", summary: "worker.deploy on worker/api-staging" }),
      "deploy api-staging",
    )
    assert.strictEqual(
      decidedTitle({ action: "worker.deploy", chip: cloudflareReachChips["worker.deploy"], target: "api-staging", summary: "raw" }),
      "deploy and manage api-staging",
    )
    assert.strictEqual(
      decidedTitle({ parts: sentence`${{ kind: "fact", text: "deploy" }} ${{ kind: "fact", text: "api-staging" }}`, summary: "raw" }),
      "deploy api-staging",
    )
    assert.strictEqual(decidedTitle({ summary: "custom.action on thing/1" }), "custom.action on thing/1")
  })
})
