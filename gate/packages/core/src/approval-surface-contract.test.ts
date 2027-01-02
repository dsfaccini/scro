/**
 * Approval-surface contract test: guards the cross-gate invariants shared
 * by the gate web app, the vault page, and iOS (`RenderModel`).
 *
 * 1. Exercises all 15 `@scro/core` gates end-to-end (real intent -> presenter
 *    `view` -> `*ApprovalContext` -> strict `decodeRenderModel` validation;
 *    GitHub's presenter lives in `@scro/web` and is verified alongside in
 *    `apps/web/src/server/github/present.test.ts`).
 * 2. Newly built single-request approvals across all 8 non-GitHub gates using
 *    real loophole-bearing actions emit zero `loophole:` facts and zero
 *    `"Narrower:"` substrings in `sections` or `context`, while legacy
 *    already-pending intents containing a `loophole:` fact still display it.
 * 3. Zero raw `snake_case` wire schema enums appear in rendered finding labels
 *    or text (outside quoted user-supplied names), every finding sentence
 *    starts with an uppercase letter or quote, and `scro` stays lowercase.
 * 4. Cloudflare binding grouping, Hyperdrive/AI warning elevation, empty-name
 *    guard, balanced-quote overflow bounding, `parseBindingFactFallback`, and
 *    `wholeBodyUnshown`-gated truncation merge hold under dense uploads.
 * 5. Every `ReachChip` (named and `anywhere`, plus resource-specific
 *    Cloudflare chips) stays `<= 36` chars and `<= 3` words with `joins`
 *    producing grammatical English.
 * 6. `decidedTitle` normalizes whitespace/newlines, reveals invisibles, quotes
 *    untrusted targets, and bounds output to `renderBounds.label`.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Base64 } from "effect/encoding"
import { AuthorizeRequest } from "./authorize-request"
import { awsApprovalContext, awsCallActions, awsDefaultPolicy, awsPresenter, awsReachChips, awsReachWords, buildAwsIntent, classifyAwsCall, evaluateAws, gatherAwsIntent } from "./aws"
import { azureApprovalContext, azureDefaultPolicy, azureFacts, azureFindingText, azurePresenter, azureReachChips, azureReachWords, buildAzureIntent, classifyAzure, evaluateAzure } from "./azure"
import {
  buildCloudflareIntent,
  classifyCloudflareCall,
  cloudflareApprovalContext,
  cloudflareBindingTypeLabel,
  cloudflareDefaultPolicy,
  cloudflareGrantOffer,
  type CloudflareIntent,
  cloudflarePresenter,
  cloudflareReachChip,
  cloudflareReachChips,
  cloudflareReachPhrase,
  cloudflareReachWords,
  evaluateCloudflare,
  findingText as cloudflareFindingText,
  gatherCloudflareIntent,
} from "./cloudflare"
import { utf8 } from "./digest"
import { buildFlyIntent, classifyFlyCall, evaluateFly, flyApprovalContext, flyDefaultPolicy, flyFacts, flyPresenter, flyReachChips, flyReachWords } from "./fly"
import { findingText as flyFindingText } from "./fly/findings"
import { buildGcpIntent, classifyGcpCall, evaluateGcp, gcpApprovalContext, gcpDefaultPolicy, gcpFacts, gcpPresenter, gcpReachChips, gcpReachWords } from "./gcp"
import { buildWorkspaceIntent, classifyWorkspaceCall, evaluateWorkspace, workspaceApprovalContext, workspaceDefaultPolicy, workspaceFacts, workspaceFindingText, workspacePresenter, workspaceReachChips, workspaceReachWords } from "./googleworkspace"
import { buildHetznerIntent, evaluateHetzner, gatherHetznerIntent, hetznerApprovalContext, hetznerDefaultPolicy, hetznerPresenter } from "./hetzner"
import { canonicalJson } from "./intent"
import { buildLlmIntent, classifyLlmCall, evaluateLlm, llmApprovalContext, llmDefaultPolicy, llmFacts, llmPresenter, llmReachChips, llmReachWords } from "./llm"
import { buildMcpIntent, evaluateMcp, gatherMcpIntent, mcpApprovalContext, mcpDefaultPolicy, mcpPresenter } from "./mcp"
import { buildPgIntentFromAction, pgApprovalContext, pgDefaultPolicy, pgPresenter } from "./pg"
import { buildSshIntent, sshApprovalContext, sshDefaultPolicy, sshPresenter } from "./ssh"
import { buildPolarIntent, evaluatePolar, gatherPolarIntent, polarApprovalContext, polarDefaultPolicy, polarPresenter } from "./polar"
import { buildRailwayIntent, classifyRailwayCall, evaluateRailway, railwayApprovalContext, railwayDefaultPolicy, railwayFacts, railwayFindingText, railwayPresenter, railwayReachChips, railwayReachWords } from "./railway"
import { evaluateWith } from "./policy"
import { type ContextLine, decodeRenderModel, renderBounds, tones, type ViewSection } from "./render-model"
import { buildRouteIntent, gatherRouteIntent, routeApprovalContext, routeDefaultPolicy, routePolicyRules, routePresenter, RouteResolver } from "./route"
import { anyOperation, decidedTitle, maxReachChipLength, maxReachChipWords, reachChipOf, type ReachChip, type ReachPhrase, sentence } from "./sentence"
import { buildSlackIntent, evaluateSlack, slackApprovalContext, slackDefaultPolicy, slackPresenter } from "./slack"
import { buildSsbrokerIntent, evaluateSsbroker, gatherSsbrokerIntent, ssbrokerApprovalContext, ssbrokerDefaultPolicy, ssbrokerPresenter } from "./ssbroker"
import { unshownKey, wholeBody } from "./unshown"

const rawWireEnumPattern = /\b(?:kv_namespace|durable_object_namespace|r2_bucket|service_binding|analytics_engine)\b/
const allowedToneSet: ReadonlySet<string> = new Set(tones)
const nonce32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const requestId = "req_contract0000000000"
const account = "0123456789abcdef0123456789abcdef"
const A = `https://api.cloudflare.com/client/v4/accounts/${account}`
const bodyHmac = "0".repeat(64)

/** Strips double-quoted user-supplied substrings before checking for raw wire enums. */
const outsideQuotes = (text: string): string => text.replace(/"(?:[^"\\]|\\.)*"/g, '""')

const startsCapitalOrQuote = (text: string): boolean => /^(?:[A-Z]|"|“)/.test(text)

const callOf = (input: {
  readonly gate?: string | undefined
  readonly method: string
  readonly url: string
  readonly body?: string | undefined
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body_truncated?: boolean | undefined
  readonly signing?: AuthorizeRequest["signing"] | undefined
}): AuthorizeRequest => ({
  request_id: requestId,
  gate: input.gate ?? "cloudflare",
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
  signing: input.signing ?? null,
})

const assertRenderModelContract = (
  gate: string,
  intent: { readonly facts: ReadonlyArray<{ readonly key: string; readonly label: string; readonly value: string }> },
  view: ReadonlyArray<ViewSection>,
  context: ReadonlyArray<ContextLine>,
  options?: { readonly forbidLoopholes?: boolean },
): void => {
  const canonical = Result.getOrThrow(canonicalJson(intent))
  const decoded = decodeRenderModel({
    v: 1 as const,
    gate,
    ceremony: "approval" as const,
    request_id: "req_AbCdEfGhIjKlMnOpQrStUv",
    signed: { change: canonical, nonce: nonce32 },
    view,
    context,
    grant: null,
  })
  if (Result.isFailure(decoded)) throw new Error(`${gate} RenderModel invalid: ${decoded.failure}`)
  for (const line of context) {
    assert.isTrue(allowedToneSet.has(line.tone), `${gate} invalid tone: ${line.tone}`)
    assert.isAtMost(line.text.length, renderBounds.text, `${gate} context too long`)
    assert.isFalse(line.text.includes("Narrower:"), `${gate} leaked Narrower: in context`)
    assert.notMatch(outsideQuotes(line.label), rawWireEnumPattern, `${gate} raw enum in label: ${line.label}`)
    assert.notMatch(outsideQuotes(line.text), rawWireEnumPattern, `${gate} raw enum in text: ${line.text}`)
    assert.notMatch(outsideQuotes(line.text), /\bScro\b/, `${gate} capitalized Scro in context: ${line.text}`)
  }
  if (options?.forbidLoopholes === true) {
    assert.isFalse(intent.facts.some((f) => f.key.startsWith("loophole:")), `${gate} emitted loophole fact`)
    assert.isFalse(intent.facts.some((f) => f.value.includes("Narrower:")), `${gate} emitted Narrower: fact`)
    assert.isFalse(view.some((s) => s.items.some((i) => i.label.includes("Loophole"))), `${gate} showed Loophole label`)
  }
  for (const f of intent.facts.filter((x) => x.key.startsWith("finding:"))) {
    assert.isTrue(startsCapitalOrQuote(f.value), `${gate} finding must start with capital or quote: ${f.value}`)
    assert.notMatch(outsideQuotes(f.label), rawWireEnumPattern, `${gate} raw enum in finding label`)
    assert.notMatch(outsideQuotes(f.value), rawWireEnumPattern, `${gate} raw enum in finding value`)
    assert.notMatch(outsideQuotes(f.value), /\bScro\b/, `${gate} capitalized Scro in finding: ${f.value}`)
  }
}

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
      { type: "hyperdrive", name: "DB_POOL" },
      { type: "ai", name: "AI" },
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
    const classified = Result.getOrThrow(classifyCloudflareCall(call))
    const callActions = classified.actions.map((a) => ({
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
      bodyHmac,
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
  it.effect("Cloudflare dense >64 KiB Worker deploy groups/humanizes bindings, elevates Hyperdrive & AI, merges truncation, and passes strict RenderModel", () =>
    Effect.gen(function* () {
      const intent = yield* buildDenseCloudflareDeploy({ bodyTruncated: true })
      const offer = cloudflareGrantOffer(cloudflareDefaultPolicy, intent)
      const view = cloudflarePresenter.approval(intent)
      const context = cloudflareApprovalContext(cloudflareDefaultPolicy, intent, offer)

      // Routine stores stay calm (info); secrets and Hyperdrive/AI stay elevated (warning) and separate.
      assert.deepStrictEqual(context.find((l) => l.label === "Stores"), {
        label: "Stores",
        text: 'The code can reach 4 stores: "SESSIONS_KV" (KV), "ROOM_DO" (Durable Object), "UPLOADS_R2" (R2), "DB" (D1)',
        tone: "info",
      })
      assert.deepStrictEqual(context.find((l) => l.label === "Secrets"), {
        label: "Secrets",
        text: 'The code can read 2 secrets: "API_KEY", "SESSION_SECRET"',
        tone: "warning",
      })
      assert.deepStrictEqual(context.find((l) => l.label === "Hyperdrive & AI"), {
        label: "Hyperdrive & AI",
        text: 'The code can use 2 elevated bindings: "DB_POOL" (Hyperdrive), "AI" (AI)',
        tone: "warning",
      })
      assert.deepStrictEqual(context.find((l) => l.label === "Upload cut"), {
        label: "Upload cut",
        text: "Part of this upload was too large for scro to read. The code may reach more than is listed.",
        tone: "warning",
      })
      assert.isFalse(context.some((l) => l.label === "Not shown here"))
      assert.isFalse(context.some((l) => l.label === "Finding: Bindings not read"))
      assert.strictEqual(intent.facts.filter((f) => f.label === "Finding: Store binding").length, 5)
      assert.strictEqual(intent.facts.filter((f) => f.label === "Finding: Secret binding").length, 2)

      assertRenderModelContract("cloudflare", intent, view, context, { forbidLoopholes: true })
    }),
  )

  it.effect("Cloudflare kept bindings join grouped lines, >5 keeps ', and N more' intact even with long names/types, and empty names read (unnamed)", () =>
    Effect.gen(function* () {
      const longName = (prefix: string) => `${prefix}_${"X".repeat(140)}`
      const intent = yield* buildDenseCloudflareDeploy({
        bodyTruncated: false,
        bindings: [
          { type: "kv_namespace", name: "" },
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
      assert.include(storeLine?.text ?? "", "(unnamed) (KV)")
      assert.match(storeLine?.text ?? "", /, and \d+ more$/)
      assert.isAtMost(storeLine?.text.length ?? 999, renderBounds.text)
      assert.match(secretLine?.text ?? "", /, and 1 more$/)
      assert.isAtMost(secretLine?.text.length ?? 999, renderBounds.text)
      assert.isFalse(context.some((l) => l.label === "Upload cut"))
      assert.strictEqual(cloudflareBindingTypeLabel("custom\u202ebinding"), '"custom⟨U+202E⟩binding"')

      // Synthetic fallback path with already-humanized labels must not double-quote "KV" / "Durable Object".
      const legacyOnlyFacts: CloudflareIntent = {
        ...intent,
        actions: intent.actions.map(({ worker: _worker, kept: _kept, ...rest }) => rest),
        facts: [
          { key: "finding:0:Store binding", label: "Finding: Store binding", value: 'The code can reach the KV "SESSIONS_KV"', code: false },
          { key: "finding:1:Store binding", label: "Finding: Store binding", value: 'The code can reach the Durable Object "ROOM_DO"', code: false },
          { key: "finding:2:Store binding", label: "Finding: Store binding", value: 'The code can reach the Hyperdrive "POOL"', code: false },
        ],
      }
      const fallbackCtx = cloudflareApprovalContext(cloudflareDefaultPolicy, legacyOnlyFacts, null)
      assert.strictEqual(fallbackCtx.find((l) => l.label === "Stores")?.text, 'The code can reach 2 stores: "SESSIONS_KV" (KV), "ROOM_DO" (Durable Object)')
      assert.strictEqual(fallbackCtx.find((l) => l.label === "Hyperdrive & AI")?.text, 'The code can use 1 elevated binding: "POOL" (Hyperdrive)')
    }),
  )

  it.effect("Cloudflare keeps truncation merge strictly gated on wholeBodyUnshown and keeps danger tier on irreversible/public findings", () =>
    Effect.gen(function* () {
      const base = yield* buildDenseCloudflareDeploy({ bodyTruncated: false })
      const bodyNotReadOnly: CloudflareIntent = {
        ...base,
        request: { ...base.request, bodyTruncated: true },
        actions: base.actions.map((a) => (a.worker === undefined ? a : { ...a, worker: { ...a.worker, metadata: "partial" } })),
        facts: [
          { key: "finding:0:Bindings not read", label: "Finding: Bindings not read", value: cloudflareFindingText({ kind: "bindings-not-read" }).text, code: false },
          { key: "finding:1:Body not read past 64 KiB", label: "Finding: Body not read past 64 KiB", value: cloudflareFindingText({ kind: "body-not-read" }).text, code: false },
        ],
      }
      const noMergeCtx = cloudflareApprovalContext(cloudflareDefaultPolicy, bodyNotReadOnly, null)
      assert.isFalse(noMergeCtx.some((l) => l.label === "Upload cut"))
      assert.isTrue(noMergeCtx.some((l) => l.label === "Finding: Bindings not read" && l.tone === "warning"))
      assert.isTrue(noMergeCtx.some((l) => l.label === "Finding: Body not read past 64 KiB" && l.tone === "warning"))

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

  it("all 8 non-GitHub gates keep displaying legacy loophole facts on already-pending intents while emitting zero new loophole facts on real loophole-bearing actions", () => {
    const legacyFact = { key: "loophole:test.action", label: "Loophole warning: test.action", value: "Legacy risk. Narrower: narrow it.", code: false }
    const baseReq = {
      method: "POST",
      url: "https://example.test/api",
      sentUrl: "https://example.test/api",
      bodyHmac,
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

    // Real loophole-bearing actions across all 8 non-GitHub gates.
    const flyBuilt = buildFlyIntent({
      call: callOf({ gate: "fly", method: "POST", url: "https://api.machines.dev/v1/apps/app1/machines/m1/exec", body: '{"command":["id"]}' }),
      url: "https://api.machines.dev/v1/apps/app1/machines/m1/exec",
      decision: evaluateFly(flyDefaultPolicy, { agentId: "laptop", actions: [{ action: "machine.exec", operationId: "Machines_execute", org: "personal", app: "app1", resource: "machine/m1", unknown: [], unresolved: [], lookups: [] }] }),
      gathered: { facts: flyFacts("Machines_execute", [], [{ action: "machine.exec", operationId: "Machines_execute", org: "personal", app: "app1", resource: "machine/m1", unknown: [], unresolved: [], lookups: [] }]), agentText: [], unreviewable: [] },
      credential: { id: "crd_test" },
      bodyHmac,
    })
    assertRenderModelContract("fly", flyBuilt, flyPresenter.approval(flyBuilt), flyApprovalContext(flyDefaultPolicy, flyBuilt, null), { forbidLoopholes: true })

    const railwayBuilt = buildRailwayIntent({
      call: callOf({ gate: "railway", method: "POST", url: "https://backboard.railway.com/graphql/v2", body: "{}" }),
      url: "https://backboard.railway.com/graphql/v2",
      decision: evaluateRailway(railwayDefaultPolicy, { agentId: "laptop", actions: [{ action: "sandbox.exec", field: "sandboxExec", workspace: "w1", project: "p1", environment: "e1", service: "s1", resource: "sandbox/sb1", unknown: [], unresolved: [], lookups: [] }] }),
      gathered: { facts: railwayFacts([], [{ action: "sandbox.exec", field: "sandboxExec", workspace: "w1", project: "p1", environment: "e1", service: "s1", resource: "sandbox/sb1", unknown: [], unresolved: [], lookups: [] }]), agentText: [], unreviewable: [] },
      credential: { id: "crd_test" },
      bodyHmac,
    })
    assertRenderModelContract("railway", railwayBuilt, railwayPresenter.approval(railwayBuilt), railwayApprovalContext(railwayDefaultPolicy, railwayBuilt, null), { forbidLoopholes: true })

    const azureCall = callOf({ gate: "azure", method: "POST", url: "https://management.azure.com/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v/accessPolicies/add" })
    const azureAction = { action: "vault.access_write" as const, operation: "Microsoft.KeyVault/vaults/accessPolicies/write", rbacOperation: "Microsoft.KeyVault/vaults/accessPolicies/write", targets: { subscription: "s", resourceGroup: "rg", vault: "v" }, resource: "vault/v", unknown: [] as const, unresolved: [] as const }
    const azureBuilt = buildAzureIntent({
      call: azureCall,
      url: azureCall.url,
      decision: evaluateAzure(azureDefaultPolicy, { agentId: "laptop", actions: [azureAction] }),
      gathered: {
        facts: azureFacts(azureCall, { url: azureCall.url, actions: [azureAction], details: [], findings: [], shown: [], roles: new Map(), pendingRoles: [], emptiedGroups: [] }),
        agentText: [],
        unreviewable: [],
      },
      credential: { id: "crd_test" },
      bodyHmac,
    })
    assertRenderModelContract("azure", azureBuilt, azurePresenter.approval(azureBuilt), azureApprovalContext(azureDefaultPolicy, azureBuilt, null), { forbidLoopholes: true })

    const gcpCall = callOf({ gate: "gcp", method: "PUT", url: "https://storage.googleapis.com/storage/v1/b/b1/iam", headers: { "content-type": "application/json" }, body: JSON.stringify({ bindings: [{ role: "roles/storage.objectViewer", members: ["allUsers"] }] }) })
    const gcpClassified = Result.getOrThrow(classifyGcpCall(gcpCall))
    const gcpBuilt = buildGcpIntent({
      call: gcpCall,
      url: gcpCall.url,
      decision: evaluateGcp(gcpDefaultPolicy, { agentId: "laptop", actions: gcpClassified.actions }),
      gathered: { facts: gcpFacts(gcpCall, gcpClassified, ["bucket.policy_write"], "redacted"), agentText: [], unreviewable: [] },
      credential: { id: "crd_test" },
      bodyHmac,
    })
    assertRenderModelContract("gcp", gcpBuilt, gcpPresenter.approval(gcpBuilt), gcpApprovalContext(gcpDefaultPolicy, gcpBuilt, null), { forbidLoopholes: true })

    const llmCall = callOf({
      gate: "llm",
      method: "POST",
      url: "https://api.openai.com/v1/realtime/sessions",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-4o-realtime-preview" }),
    })
    const llmClassified = Result.getOrThrow(classifyLlmCall(llmCall))
    const llmBuilt = buildLlmIntent({
      call: llmCall,
      url: llmCall.url,
      decision: evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: llmClassified.actions }),
      gathered: { facts: llmFacts(llmCall, llmClassified, "redacted"), agentText: [], unreviewable: [] },
      credential: { id: "crd_test" },
      bodyHmac,
    })
    assertRenderModelContract("llm", llmBuilt, llmPresenter.approval(llmBuilt), llmApprovalContext(llmDefaultPolicy, llmBuilt, null), { forbidLoopholes: true })

    const wsCall = callOf({ gate: "googleworkspace", method: "POST", url: "https://gmail.googleapis.com/gmail/v1/users/me/messages/send" })
    const wsAction = { action: "mail.send" as const, method: "gmail.users.messages.send", resource: "users/me/messages/send", targets: { recipient: "team@example.com" }, unknown: [] as const, unresolved: [] as const, party: { as: "To", standing: "internal" as const } }
    const wsBuilt = buildWorkspaceIntent({
      call: wsCall,
      url: wsCall.url,
      decision: evaluateWorkspace(workspaceDefaultPolicy, { agentId: "laptop", actions: [wsAction] }),
      gathered: {
        ...workspaceFacts(
          wsCall,
          { document: "gmail.v1", method: "gmail.users.messages.send", url: wsCall.url, body: { _tag: "None" }, actions: [wsAction], findings: [] },
          evaluateWorkspace(workspaceDefaultPolicy, { agentId: "laptop", actions: [wsAction] }),
          workspaceDefaultPolicy,
        ),
        unreviewable: [],
      },
      credential: { id: "crd_test" },
      bodyHmac,
    })
    assertRenderModelContract("googleworkspace", wsBuilt, workspacePresenter.approval(wsBuilt), workspaceApprovalContext(workspaceDefaultPolicy, wsBuilt, null), { forbidLoopholes: true })

    // Verify helper compile coverage for classifyAzure / classifyWorkspaceCall / classifyRailwayCall / classifyFlyCall.
    void classifyAzure
    void classifyWorkspaceCall
    void classifyRailwayCall
    void classifyFlyCall
  })

  it.effect("AWS newly gathered bucket policy intent emits zero loophole facts, keeps scro lowercase, and passes strict RenderModel", () =>
    Effect.gen(function* () {
      const policyDoc = JSON.stringify({
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::999999999999:root" }, Action: "s3:GetObject", Resource: "arn:aws:s3:::team-reports/*" }],
      })
      const call = callOf({
        gate: "aws",
        method: "PUT",
        url: "https://team-reports.s3.amazonaws.com/?policy",
        body: policyDoc,
        signing: { service: "s3", region: "us-east-1", service_model: "s3" },
      })
      const classified = Result.getOrThrow(classifyAwsCall(call))
      const actions = awsCallActions(classified, "123456789012")
      const decision = evaluateAws(awsDefaultPolicy, { agentId: "laptop", actions })
      const gathered = yield* gatherAwsIntent(call, decision, awsDefaultPolicy)
      const built = buildAwsIntent({
        call,
        url: call.url,
        decision,
        gathered,
        credential: { id: "crd_test", account: "123456789012", stamp: "0".repeat(32) },
        bodyHmac,
      })
      assertRenderModelContract("aws", built, awsPresenter.approval(built), awsApprovalContext(awsDefaultPolicy, built, null), { forbidLoopholes: true })
    }),
  )

  it.effect("remaining 7 core gates (hetzner, mcp, pg, polar, route, slack, ssbroker) pass strict RenderModel validation", () =>
    Effect.gen(function* () {
      // hetzner
      const hzCall = callOf({ gate: "hetzner", method: "DELETE", url: "https://api.hetzner.cloud/v1/servers/42" })
      const hzAction = { action: "server.delete" as const, targets: { server: "web-1" }, serverId: "42", server: "web-1", unresolved: [] as const }
      const hzDecision = evaluateHetzner(hetznerDefaultPolicy, { agentId: "laptop", actions: [hzAction] })
      const hzIntent = buildHetznerIntent({ call: hzCall, url: hzCall.url, decision: hzDecision, gathered: yield* gatherHetznerIntent(hzCall, hzDecision), credential: { id: "crd_test" }, bodyHmac })
      assertRenderModelContract("hetzner", hzIntent, hetznerPresenter.approval(hzIntent), hetznerApprovalContext(hetznerDefaultPolicy, hzIntent, null))

      // mcp
      const mcpCall = callOf({ gate: "mcp", method: "POST", url: "https://mcp.example.com/rpc", body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}' })
      const mcpAction = {
        action: "mcp.tool_call" as const,
        targets: { server: "mcp.example.com", tool: "echo" },
        unresolved: [] as const,
        credential: "crd_test",
        serverOrigin: "mcp.example.com",
        method: "tools/call",
        tool: "echo",
        bodyTruncated: false,
        scalarArgs: [] as const,
        omittedArgs: [] as const,
      }
      const mcpDecision = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: [mcpAction] })
      const mcpIntent = buildMcpIntent({ call: mcpCall, url: mcpCall.url, decision: mcpDecision, gathered: yield* gatherMcpIntent(mcpCall, mcpDecision, mcpDefaultPolicy), credential: { id: "crd_test" }, bodyHmac })
      assertRenderModelContract("mcp", mcpIntent, mcpPresenter.approval(mcpIntent), mcpApprovalContext(mcpDefaultPolicy, mcpIntent, null))

      // pg
      const pgAction = {
        action: "pg.read" as const,
        targets: { target: "t1", operation: "list_users" },
        unresolved: [] as const,
        targetId: "t1",
        targetRevision: 1,
        environment: "staging",
        endpointHostPortDb: "db.example.test:5432/app",
        tlsCaSha256: "0".repeat(64),
        tenantId: "tenant1",
        tenantLabel: "tenant1",
        operationId: "list_users",
        mcpToolName: "list_users",
        kind: "read" as const,
        requestedRole: "read" as const,
        credentialId: "crd_test",
        credentialStamp: "0".repeat(32),
        contractSha256: "0".repeat(64),
        opSha256: "0".repeat(64),
        sqlRevision: "1",
        expectedObjectSha256: "0".repeat(64),
        resourceType: "table",
        resourceId: "users",
        displayEffect: "read",
        displayArgsJson: "{}",
        actionId: "act_1",
        requestCommitment: "0".repeat(64),
      }
      const pgIntent = buildPgIntentFromAction({ agentId: "laptop", requestId, url: "https://pg.example.com/query", bodyHmac, action: pgAction, credential: { id: "crd_test" } })
      assertRenderModelContract("pg", pgIntent, pgPresenter.approval(pgIntent), pgApprovalContext(pgDefaultPolicy, pgIntent, null))

      // polar
      const polarCall = callOf({ gate: "polar", method: "DELETE", url: "https://api.polar.sh/v1/subscriptions/sub_1" })
      const polarAction = { action: "subscription.cancel" as const, targets: { credential: "crd_test", route: "DELETE /v1/subscriptions/{id}", item: "sub_1" }, unresolved: [] as const }
      const polarDecision = evaluatePolar(polarDefaultPolicy, { agentId: "laptop", actions: [polarAction] })
      const polarIntent = buildPolarIntent({ call: polarCall, url: polarCall.url, decision: polarDecision, gathered: yield* gatherPolarIntent(polarCall, polarDecision), credential: { id: "crd_test" }, bodyHmac })
      assertRenderModelContract("polar", polarIntent, polarPresenter.approval(polarIntent), polarApprovalContext(polarDefaultPolicy, polarIntent, null))

      // route
      const routeCall = callOf({ gate: "route", method: "POST", url: "https://example.test/v1/items" })
      const routeAction = { action: "route.call" as const, targets: { host: "example.test", method: "POST", path: "/v1/items", rule: "POST example.test/v1/*" }, unresolved: [] as const }
      const routeDecision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: "laptop", actions: [routeAction] })
      const routeGathered = yield* gatherRouteIntent(routeCall, routeDecision).pipe(
        Effect.provideService(RouteResolver, RouteResolver.of({ fetch: () => Effect.succeed({ status: 404, body: utf8("") }), selfAddresses: Effect.succeed([]) })),
      )
      const routeIntent = buildRouteIntent({ call: routeCall, url: routeCall.url, decision: routeDecision, gathered: routeGathered, credential: { id: "crd_test" }, bodyHmac })
      assertRenderModelContract("route", routeIntent, routePresenter.approval(routeIntent), routeApprovalContext(routeIntent))

      // slack
      const slackCall = callOf({ gate: "slack", method: "POST", url: "https://slack.com/api/chat.postMessage" })
      const slackAction = { action: "message.post" as const, targets: { method: "chat.postMessage", conversation: "C012345" }, unresolved: [] as const }
      const slackDecision = evaluateSlack(slackDefaultPolicy, { agentId: "laptop", actions: [slackAction] })
      const slackIntent = buildSlackIntent({ call: slackCall, url: slackCall.url, decision: slackDecision, gathered: { facts: [], agentText: [], unreviewable: [] }, credential: { id: "crd_test" }, bodyHmac })
      assertRenderModelContract("slack", slackIntent, slackPresenter.approval(slackIntent), slackApprovalContext(slackDefaultPolicy, slackIntent, null))

      // ssh
      const sshIntent = buildSshIntent({
        agentId: "laptop",
        instanceId: undefined,
        bodyHmac,
        action: {
          action: "ssh.connect",
          unresolved: [],
          targetId: "build-box",
          targetLabel: "Build box",
          environment: "staging",
          remoteUser: "deploy",
          hostKeyFingerprint: "SHA256:AAAA",
          keyAlgorithm: "ssh-ed25519",
          credentialId: "crd_test",
          approverRequirement: "ios_if_paired",
          phonePaired: false,
          dataSha256: "0".repeat(64),
          requestCommitment: "0".repeat(64),
          facts: [{ key: "ssh:target", label: "Target", value: "Build box", code: false }],
        },
      })
      assertRenderModelContract("ssh", sshIntent, sshPresenter.approval(sshIntent), sshApprovalContext(sshDefaultPolicy, sshIntent, null))

      // ssbroker
      const sbCall = callOf({ gate: "ssbroker", method: "DELETE", url: "https://broker.example.test/v1/pending/dev_1" })
      const sbAction = { action: "broker.pending_device.delete" as const, targets: { broker: "broker.example.test" }, unnamed: [] as const, broker: "broker.example.test", device: "dev_1", unshown: [] as const, unresolved: [] as const }
      const sbDecision = evaluateSsbroker(ssbrokerDefaultPolicy, { agentId: "laptop", actions: [sbAction] })
      const sbIntent = buildSsbrokerIntent({ call: sbCall, url: sbCall.url, decision: sbDecision, gathered: gatherSsbrokerIntent(sbDecision), credential: { id: "crd_test" }, bodyHmac })
      assertRenderModelContract("ssbroker", sbIntent, ssbrokerPresenter.approval(sbIntent), ssbrokerApprovalContext(ssbrokerDefaultPolicy, sbIntent, null))
    }),
  )

  it("capitalizes every finding sentence across all providers and keeps scro lowercase", () => {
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
      assert.notMatch(outsideQuotes(s), /\bScro\b/, `scro must stay lowercase: ${s}`)
    }
  })

  it("enforces short ReachChip bounds (named, anywhere, and resource-specific Cloudflare chips)", () => {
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
        if (operation.trim().length > maxReachChipLength || operation.trim().split(/\s+/).filter(Boolean).length > maxReachChipWords) {
          assert.isDefined(override, `${gate} ${action} must define explicit ReachChip`)
          assert.isTrue(override?.scopeDetail?.endsWith("."), `${gate} ${action} scopeDetail must end with period`)
        }
        const resolved = reachChipOf(action, phrase, override)
        assert.isAbove(resolved.chip.length, 0)
        assert.isAtMost(resolved.chip.length, maxReachChipLength)
        assert.isAtMost(resolved.chip.trim().split(/\s+/).filter(Boolean).length, maxReachChipWords)
        if (Array.isArray(phrase)) {
          const anywhere = reachChipOf(action, phrase, override, "anything in org acme")
          assert.isAbove(anywhere.chip.length, 0)
          assert.isAtMost(anywhere.chip.length, maxReachChipLength)
          assert.isAtMost(anywhere.chip.trim().split(/\s+/).filter(Boolean).length, maxReachChipWords)
        }
      }
    }
    assert.deepStrictEqual(cloudflareReachChip("worker.deploy", "registry/app"), {
      chip: "get credentials",
      joins: " for",
      scopeDetail: "Covers getting push and pull credentials for the container registry.",
    })
    assert.deepStrictEqual(cloudflareReachChip("secret.write", "store/main"), {
      chip: "manage secrets store",
      joins: "",
      scopeDetail: "Covers putting or deleting any secret of, or deleting, the secrets store.",
    })
    assert.strictEqual(cloudflareReachPhrase("worker.deploy", "registry/app"), "get push and pull credentials for")
  })

  it("decidedTitle quotes untrusted targets, neutralizes newlines/tabs/invisibles, uses joins, and bounds to renderBounds.label", () => {
    assert.strictEqual(
      decidedTitle({ operation: "deploy", target: "api-staging", summary: "worker.deploy on worker/api-staging" }),
      "deploy api-staging",
    )
    assert.strictEqual(
      decidedTitle({ action: "worker.deploy", chip: cloudflareReachChips["worker.deploy"], target: "api-staging", summary: "raw" }),
      "deploy and manage api-staging",
    )
    assert.strictEqual(
      decidedTitle({ action: "zerotrust.write", chip: cloudflareReachChips["zerotrust.write"], target: "acme", summary: "raw" }),
      "manage Zero Trust in acme",
    )
    assert.strictEqual(
      decidedTitle({ operation: "deploy", target: "api\n\t\u202eFAKE", summary: "raw" }),
      'deploy “api ⟨U+202E⟩FAKE”',
    )
    const partsWithControl = decidedTitle({ parts: sentence`${{ kind: "fact", text: "deploy\n" }} ${{ kind: "fact", text: "api\u200b" }}`, summary: "raw" })
    assert.strictEqual(partsWithControl, "deploy api⟨U+200B⟩")
    const longTarget = decidedTitle({ operation: "deploy", target: "x".repeat(400), summary: "raw" })
    assert.isAtMost(longTarget.length, renderBounds.label)
    const longSummary = decidedTitle({ summary: `a\nb\tc ${"z".repeat(400)}` })
    assert.notInclude(longSummary, "\n")
    assert.notInclude(longSummary, "\t")
    assert.isAtMost(longSummary.length, renderBounds.label)
  })
})
