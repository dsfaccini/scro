/**
 * Headless Chromium preview and automated layout-defect gate runner.
 *
 * Drives the REAL built Gate App (`gate/apps/web/dist/server/server.js`) and
 * the REAL Vault Page (`proxy/internal/admin/assets/` via `VaultPreviewServer`)
 * over `OriginBridge` + unrouted `RehearsalBrowser` (`https://gate.test` and
 * `https://vault.test`) with a real CDP virtual passkey.
 *
 * Evaluates every fixture across phone (`390×844`) and desktop (`1280×800`)
 * viewports in both light and dark color schemes, writes organized PNG
 * screenshots plus `report.json` and `index.html`, and reports every layout,
 * action-reachability, text-overlap, contrast, a11y, CSP, or page error defect.
 */
import { type ChildProcess, spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { ActionV1, actionDigestFromAction, actionRequestCommitment, canonicalJson } from "@scro/core"
import { Effect, Result, Schema } from "effect"
import type { Page } from "playwright-core"
import {
  checkActiveFocusNotObscured,
  checkDecisionScreen,
  checkHints,
  checkInputFontSizes,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkNoTextOverlap,
  checkPrimaryActionsReachable,
  checkSigningReview,
  checkThemeColorMatchesTopEdge,
  checkTouchTargets,
} from "../../../../../scripts/browser-a11y-checks.mjs"
import { repoRoot } from "../../paths"
import { freePort, run } from "../../processes"
import { toolEnv } from "../../topology"
import { gateOrigin, RehearsalBrowser, vaultOrigin } from "../browser"
import {
  type LayoutDefect,
  type PreviewReport,
  type PreviewTheme,
  type PreviewViewportName,
  type ScreenCheckRecord,
  writePreviewReport,
} from "./report"
import type {
  ApprovalFixture,
  CredentialOfferFixture,
  CredentialRequestFixture,
  PreviewFixture,
  PreviewSurface,
} from "./schema"
import { PREVIEW_VAULT_ID, VaultPreviewServer } from "./vault-server"

const VIEWPORTS: ReadonlyArray<{ readonly name: PreviewViewportName; readonly width: number; readonly height: number }> = [
  { name: "phone", width: 390, height: 844 },
  { name: "desktop", width: 1280, height: 800 },
]
const THEMES: ReadonlyArray<PreviewTheme> = ["light", "dark"]
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]

interface TouchTargetWaiver {
  readonly selector: string
  readonly reason: string
}

const GATE_TOUCH_WAIVERS: ReadonlyArray<TouchTargetWaiver> = [
  { selector: "p a[href], li a[href]:not(.list-row):not(.card-link), .decided-line a[href]", reason: "WCAG 2.5.8 inline sentence links" },
]

const VAULT_TOUCH_WAIVERS: ReadonlyArray<TouchTargetWaiver> = [
  { selector: ".vault-actions .icon-button", reason: "C507 phone header Extend/Lock 36px width" },
  { selector: "a.dashboard-link", reason: "WCAG 2.5.8 inline link inside prose sentence" },
  { selector: "p a[href]:not(.button)", reason: "WCAG 2.5.8 inline sentence links" },
]

const OverflowResultSchema = Schema.Struct({
  scrollWidth: Schema.Number,
  innerWidth: Schema.Number,
  ok: Schema.Boolean,
})

const PrimaryActionFailureSchema = Schema.Struct({
  reason: Schema.String,
  element: Schema.optionalKey(Schema.String),
  ancestor: Schema.optionalKey(Schema.String),
  coveredBy: Schema.optionalKey(Schema.String),
})

const PrimaryActionsResultSchema = Schema.Struct({
  ok: Schema.Boolean,
  checked: Schema.Number,
  failures: Schema.Array(PrimaryActionFailureSchema),
})

const TextOverlapResultSchema = Schema.Struct({
  ok: Schema.Boolean,
  failures: Schema.Array(
    Schema.Struct({
      first: Schema.String,
      second: Schema.String,
      overlapPx: Schema.Struct({ width: Schema.Number, height: Schema.Number }),
    }),
  ),
})

const NestedInteractiveSchema = Schema.Array(
  Schema.Struct({
    parent: Schema.String,
    nested: Schema.String,
    text: Schema.String,
  }),
)

const ThemeColorResultSchema = Schema.Struct({
  ok: Schema.Boolean,
  reason: Schema.optionalKey(Schema.String),
  meta: Schema.optionalKey(Schema.String),
  metaRgb: Schema.optionalKey(Schema.String),
  edgeRgb: Schema.optionalKey(Schema.String),
})

const SmallInputsSchema = Schema.Array(
  Schema.Struct({
    tag: Schema.String,
    id: Schema.NullOr(Schema.String),
    fontSize: Schema.Number,
  }),
)

const TouchTargetResultSchema = Schema.Struct({
  failures: Schema.Array(
    Schema.Struct({
      reason: Schema.String,
      tag: Schema.String,
      id: Schema.NullOr(Schema.String),
      text: Schema.String,
      width: Schema.optionalKey(Schema.Number),
      height: Schema.optionalKey(Schema.Number),
    }),
  ),
  usedWaivers: Schema.Array(Schema.String),
})

const FocusObscuredResultSchema = Schema.Struct({
  ok: Schema.Boolean,
  obscuredBy: Schema.optionalKey(Schema.String),
  active: Schema.optionalKey(Schema.String),
})

const StringArraySchema = Schema.Array(Schema.String)
const NullableStringArraySchema = Schema.NullOr(StringArraySchema)

const AxeResultsSchema = Schema.Struct({
  violations: Schema.Array(
    Schema.Struct({
      id: Schema.String,
      help: Schema.String,
      nodes: Schema.Array(
        Schema.Struct({
          target: Schema.Array(Schema.Unknown),
          failureSummary: Schema.optional(Schema.String),
        }),
      ),
    }),
  ),
})
const decodeAxeResults = Schema.decodeUnknownSync(AxeResultsSchema)

const PasskeyCreateResultSchema = Schema.Struct({
  credential_id: Schema.String,
  public_key: Schema.String,
})

const readAxeSource = (): string => {
  const candidates = [
    join(repoRoot, "node_modules", "axe-core", "axe.min.js"),
    join(repoRoot, "apps", "web", "node_modules", "axe-core", "axe.min.js"),
  ]
  for (const p of candidates) {
    if (existsSync(p)) return readFileSync(p, "utf8")
  }
  throw new Error(`axe-core not found; run \`bun install\` in ${repoRoot}`)
}

const ensureWebBuilt = async (skipBuild: boolean): Promise<void> => {
  const serverEntry = join(repoRoot, "apps", "web", "dist", "server", "server.js")
  if (skipBuild && existsSync(serverEntry)) return
  if (!existsSync(serverEntry) || !skipBuild) {
    await run("bun", ["run", "--filter", "@scro/web", "build"], {
      env: toolEnv(),
      cwd: repoRoot,
      timeoutMs: 300_000,
    })
  }
}

const startGateServer = async (input: {
  readonly port: number
  readonly database: string
  readonly seamSecret: string
  readonly fetchUrl: string
  readonly onSpawn?: (child: ChildProcess) => void
  readonly onLog?: (chunk: string) => void
}): Promise<ChildProcess> => {
  const webDir = join(repoRoot, "apps", "web")
  const server = spawn("node", ["node_modules/.bin/srvx", "--prod", "dist/server/server.js"], {
    cwd: webDir,
    env: {
      PATH: process.env["PATH"] ?? "",
      HOME: process.env["HOME"] ?? "",
      HOST: "127.0.0.1",
      PORT: String(input.port),
      SCRO_GATE_DATABASE: input.database,
      SCRO_GATE_ORIGIN: gateOrigin,
      SCRO_GATE_SEAM_SECRET: input.seamSecret,
      SCRO_GATE_PROXY_CREDENTIAL_ID: "github-main",
      SCRO_GATE_VAULT_URL: vaultOrigin,
      SCRO_GATE_PROXY_FETCH_URL: input.fetchUrl,
      SCRO_GATE_PUSH_RELAY_URL: "off",
    },
    stdio: ["ignore", "pipe", "pipe"],
    detached: process.platform !== "win32",
  })
  input.onSpawn?.(server)

  try {
    await new Promise<void>((resolveReady, rejectReady) => {
      let log = ""
      const timer = setTimeout(() => {
        killChildGroup(server, "SIGKILL")
        rejectReady(new Error(`Gate server did not listen within 30s:\n${log}`))
      }, 30_000)
      const onData = (chunk: Buffer) => {
        const text = chunk.toString()
        input.onLog?.(text)
        log += text
        if (log.includes("Listening on")) {
          clearTimeout(timer)
          resolveReady()
        }
      }
      server.stdout?.on("data", onData)
      server.stderr?.on("data", onData)
      server.once("exit", (code) => {
        clearTimeout(timer)
        rejectReady(new Error(`Gate server exited early (${code ?? "signal"}):\n${log}`))
      })
    })

    // Trigger DB migrations and bind Gate's staged vault metadata to our preview Vault ID.
    await fetch(`http://127.0.0.1:${input.port}/api/session`)
    const db = new DatabaseSync(input.database)
    try {
      db.exec("PRAGMA busy_timeout = 5000")
      db.prepare(
        `UPDATE gate_meta
         SET vault_id = ?, enforcement_mode = 'staged', enforcement_generation = 0,
             global_signout_epoch = 1, last_fence_seq = 1, last_rev_seq = 0,
             pending_reconcile_vault_id = NULL, pending_reconcile_generation = 0,
             pending_initial_setup_genesis = 0, initial_genesis_fence_witness = NULL
         WHERE id = 1`,
      ).run(PREVIEW_VAULT_ID)
      db.prepare(
        `INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
         VALUES (1, 1, 1, ?)
         ON CONFLICT (id) DO UPDATE SET state_seq = 1, audit_records = 1, vault_id = excluded.vault_id`,
      ).run(PREVIEW_VAULT_ID)
      db.prepare(
        `UPDATE poll_watermark
         SET vault_id = ?, enforcement_generation = 0, legacy_authority_observed = 1,
             fence_seq = 1, global_signout_epoch = 1, state_seq = 1, audit_records = 1,
             blocks_applied_fence_seq = 1, blocks_applied_global_signout_epoch = 1,
             blocks_applied_state_seq = 1, blocks_applied_audit_records = 1,
             blocks_applied_rev = '0', blocks_observed_rev = '0'
         WHERE id = 1`,
      ).run(PREVIEW_VAULT_ID)
    } finally {
      db.close()
    }
    // Match `browser/app.ts`'s `nextSecond()` so staged vault-witness timestamps never race.
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 1100))

    return server
  } catch (error) {
    await stopChild(server)
    throw error
  }
}

const killChildGroup = (child: ChildProcess, signal: NodeJS.Signals): void => {
  if (process.platform !== "win32" && child.pid !== undefined) {
    try {
      process.kill(-child.pid, signal)
      return
    } catch {
      // Fall back to direct child kill when the process group is already gone.
    }
  }
  child.kill(signal)
}

const stopChild = (child: ChildProcess | undefined): Promise<void> =>
  new Promise((resolveStop) => {
    if (child === undefined || child.exitCode !== null || child.signalCode !== null) {
      resolveStop()
      return
    }
    const timer = setTimeout(() => {
      killChildGroup(child, "SIGKILL")
      resolveStop()
    }, 8_000)
    child.once("exit", () => {
      clearTimeout(timer)
      resolveStop()
    })
    killChildGroup(child, "SIGTERM")
  })

const randomId = (prefix: string, bytes = 12): string => `${prefix}_${randomBytes(bytes).toString("base64url").slice(0, 16)}`
const randomB64u16 = (): string => randomBytes(16).toString("base64url")
const isoUtc = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z")

const extractRequestFields = (
  intent: Readonly<Record<string, unknown>>,
): {
  readonly method: string
  readonly url: string
  readonly sentUrl: string
  readonly bodyHmac: string
  readonly bodyTruncated: boolean
  readonly credentialId: string
  readonly instanceId: string | undefined
  readonly signing: Readonly<Record<string, unknown>> | null
} => {
  const reqObj = intent["request"]
  const credObj = intent["credential"]
  const credentialId =
    typeof credObj === "object" && credObj !== null && "id" in credObj && typeof credObj.id === "string"
      ? credObj.id
      : "github-main"
  const instanceId = typeof intent["instanceId"] === "string" ? intent["instanceId"] : undefined

  if (typeof reqObj === "object" && reqObj !== null) {
    const method = "method" in reqObj && typeof reqObj.method === "string" ? reqObj.method : "POST"
    const url = "url" in reqObj && typeof reqObj.url === "string" ? reqObj.url : "https://api.example.test/"
    const sentUrl = "sentUrl" in reqObj && typeof reqObj.sentUrl === "string" ? reqObj.sentUrl : url
    const bodyHmac = "bodyHmac" in reqObj && typeof reqObj.bodyHmac === "string" ? reqObj.bodyHmac : "a".repeat(64)
    const bodyTruncated = "bodyTruncated" in reqObj && typeof reqObj.bodyTruncated === "boolean" ? reqObj.bodyTruncated : false
    let signing: Readonly<Record<string, unknown>> | null = null
    if ("signing" in reqObj && typeof reqObj.signing === "object" && reqObj.signing !== null && !Array.isArray(reqObj.signing)) {
      signing = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(reqObj.signing)
    }
    return { method, url, sentUrl, bodyHmac, bodyTruncated, credentialId, instanceId, signing }
  }
  return {
    method: "POST",
    url: "https://api.example.test/",
    sentUrl: "https://api.example.test/",
    bodyHmac: "a".repeat(64),
    bodyTruncated: false,
    credentialId,
    instanceId,
    signing: null,
  }
}

const seedApprovalInDb = (
  database: string,
  fixture: ApprovalFixture,
): { readonly approvalId: string; readonly requestId: string; readonly intentObj: Readonly<Record<string, unknown>> } => {
  const intentObj = fixture.intent
  if (intentObj === undefined) {
    throw new Error(`seedApprovalInDb requires fixture.intent on ${fixture.id}`)
  }
  const canonicalIntent = Result.getOrThrow(canonicalJson(intentObj))
  const now = Date.now()
  const approvalId = randomId("apr")
  const requestId = `req_${randomBytes(16).toString("base64url").slice(0, 22)}`
  const agentId = (fixture.agentId ?? (typeof intentObj["agentId"] === "string" ? intentObj["agentId"] : "laptop-claude")).toLowerCase()
  const subject = fixture.subject ?? `${fixture.gate}:${fixture.id}`
  const agentAddr = fixture.agentAddr ?? "192.0.2.10"
  const fingerprint = createHash("sha256").update(`${fixture.id}:${approvalId}`).digest("hex")
  const denyKey = createHash("sha256").update(`deny:${fixture.id}:${approvalId}`).digest("hex")
  const stateJson = JSON.stringify({ _tag: "Pending", createdAt: now })
  const chosenJson = fixture.chosen === undefined ? null : JSON.stringify(fixture.chosen)

  const db = new DatabaseSync(database)
  try {
    db.exec("PRAGMA busy_timeout = 5000")
    if (fixture.previousIntent !== undefined) {
      const prevCanonical = Result.getOrThrow(canonicalJson(fixture.previousIntent))
      const prevId = randomId("apr")
      const prevReqId = `req_${randomBytes(16).toString("base64url").slice(0, 22)}`
      const prevCreated = now - 3_600_000
      const prevApproved = now - 3_500_000
      db.prepare(
        `INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, agent_addr, status, state, deadline, created_at, approved_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved', ?, ?, ?, ?)`,
      ).run(
        prevId,
        fixture.gate,
        agentId,
        createHash("sha256").update(`prev:${fixture.id}:${prevId}`).digest("hex"),
        createHash("sha256").update(`prev-deny:${fixture.id}:${prevId}`).digest("hex"),
        subject,
        prevCanonical,
        prevReqId,
        agentAddr,
        JSON.stringify({ _tag: "Approved", createdAt: prevCreated, approvedAt: prevApproved, grant: null }),
        prevApproved + 900_000,
        prevCreated,
        prevApproved,
      )
    }

    db.prepare(
      `INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, agent_addr, status, state, deadline, created_at, chosen)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`,
    ).run(
      approvalId,
      fixture.gate,
      agentId,
      fingerprint,
      denyKey,
      subject,
      canonicalIntent,
      requestId,
      agentAddr,
      stateJson,
      now + 3_600_000,
      now,
      chosenJson,
    )
  } finally {
    db.close()
  }

  return { approvalId, requestId, intentObj }
}

const clearApprovalState = (database: string): void => {
  const db = new DatabaseSync(database)
  try {
    db.exec("PRAGMA busy_timeout = 5000")
    db.exec("DELETE FROM approvals; DELETE FROM policy_versions;")
  } finally {
    db.close()
  }
}

const seedPolicyOverride = (database: string, gate: string, policyOverride: Readonly<Record<string, unknown>>): void => {
  const canonical = Result.getOrThrow(canonicalJson(policyOverride))
  const now = Date.now()
  const db = new DatabaseSync(database)
  try {
    db.exec("PRAGMA busy_timeout = 5000")
    db.prepare(
      `INSERT OR REPLACE INTO policy_versions (gate, version, policy, change, signed_by, signature, created_at, signer_key)
       VALUES (?, 1, ?, '{}', 'preview-passkey', '{}', ?, NULL)`,
    ).run(gate, canonical, now)
  } finally {
    db.close()
  }
}

const triggerAuthorizeFixture = async (input: {
  readonly gatePort: number
  readonly seamSecret: string
  readonly database: string
  readonly fixture: ApprovalFixture
}): Promise<{
  readonly approvalId: string
  readonly requestId: string
  readonly intentObj: Readonly<Record<string, unknown>>
  readonly release: () => Promise<void>
}> => {
  const endpoint = input.fixture.authorizeEndpoint ?? "/v1/authorize"
  const rawBody = input.fixture.authorize
  if (rawBody === undefined) {
    throw new Error(`authorize fixture ${input.fixture.id} missing authorize payload`)
  }
  let requestId: string
  let payload: unknown
  if (endpoint === "/v1/authorize-action") {
    const decoded = Schema.decodeUnknownSync(ActionV1)(rawBody)
    requestId = `req_${randomBytes(16).toString("base64url").slice(0, 22)}`
    const actionId = `act_${randomBytes(16).toString("base64url").slice(0, 22)}`
    const nowMs = Date.now()
    const baseAction: ActionV1 = {
      ...decoded,
      operation: {
        ...decoded.operation,
        request_id: requestId,
        action_id: actionId,
      },
      authority: {
        ...decoded.authority,
        issued_at_ms: nowMs,
        deadline_at_ms: nowMs + 92_000,
      },
    }
    if (baseAction.state.request_commitment === "0".repeat(64)) {
      const digest = await Effect.runPromise(actionDigestFromAction(baseAction))
      const commitment = await Effect.runPromise(actionRequestCommitment(input.seamSecret, digest))
      payload = {
        ...baseAction,
        state: {
          ...baseAction.state,
          request_commitment: commitment,
        },
      }
    } else {
      payload = baseAction
    }
  } else {
    requestId =
      typeof rawBody["request_id"] === "string" && rawBody["request_id"].length > 0
        ? rawBody["request_id"]
        : `req_${randomBytes(16).toString("base64url").slice(0, 22)}`
    payload = { ...rawBody, request_id: requestId }
  }

  const controller = new AbortController()
  let earlyResponse: { readonly status: number; readonly body: string } | undefined
  const resPromise = fetch(`http://127.0.0.1:${input.gatePort}${endpoint}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${input.seamSecret}`,
      "content-type": "application/json",
    },
    body: JSON.stringify(payload),
    signal: controller.signal,
  })
    .then(async (res) => {
      const body = await res.text().catch(() => "")
      earlyResponse = { status: res.status, body }
    })
    .catch(() => undefined)

  // Poll disposable SQLite until the pending approval row appears (up to 10s),
  // failing fast if the authorize call returns early without opening an approval.
  const deadline = Date.now() + 10_000
  let row: { readonly id: string; readonly intent: string } | undefined
  const db = new DatabaseSync(input.database)
  try {
    db.exec("PRAGMA busy_timeout = 5000")
    while (Date.now() < deadline) {
      const found = db
        .prepare("SELECT id, intent FROM approvals WHERE request_id = ? AND status = 'pending' ORDER BY created_at DESC LIMIT 1")
        .get(requestId)
      if (
        found !== undefined &&
        typeof found === "object" &&
        found !== null &&
        "id" in found &&
        typeof found.id === "string" &&
        "intent" in found &&
        typeof found.intent === "string"
      ) {
        row = { id: found.id, intent: found.intent }
        break
      }
      if (earlyResponse !== undefined) {
        break
      }
      await new Promise((r) => setTimeout(r, 50))
    }
  } finally {
    db.close()
  }

  const release = async () => {
    controller.abort()
    await resPromise
  }

  if (row === undefined) {
    await release()
    const detail =
      earlyResponse !== undefined
        ? ` (HTTP ${earlyResponse.status}: ${earlyResponse.body.slice(0, 400)})`
        : ""
    throw new Error(`authorize fixture ${input.fixture.id} did not open a pending approval on ${endpoint}${detail}`)
  }

  const parsedIntent: unknown = JSON.parse(row.intent)
  const intentObj = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(parsedIntent)
  return { approvalId: row.id, requestId, intentObj, release }
}

const waitForVisibleOrExplain = async (page: Page, selector: string, label: string, timeout = 15_000): Promise<void> => {
  try {
    await page.locator(selector).waitFor({ state: "visible", timeout })
  } catch (error) {
    const bodyText = await page
      .evaluate(`(() => {
        const err = document.querySelector("#error:not([hidden])");
        const errText = err ? "ERROR: " + (err.textContent || "").trim() + "\\n" : "";
        const mainText = ((document.querySelector("#ceremony-main, #key-main, main") || document.body)?.innerText || "").slice(0, 600);
        return errText + mainText;
      })()`)
      .catch(() => "")
    const detail = typeof bodyText === "string" && bodyText.trim().length > 0 ? `\nPage text:\n${bodyText.trim()}` : ""
    throw new Error(`${label}: timed out waiting for ${selector} at ${page.url()}${detail}`, { cause: error })
  }
}
const nextPaint = async (page: Page): Promise<void> => {
  await page.evaluate("new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
}

const runAxeOnPage = async (
  rb: RehearsalBrowser,
  axeSource: string,
  theme: PreviewTheme,
): Promise<ReturnType<typeof decodeAxeResults>> => {
  const hasAxe = (await rb.page.evaluate("typeof window.axe === 'object'")) === true
  if (!hasAxe) {
    await rb.cdp.send("Page.setBypassCSP", { enabled: true })
    try {
      await rb.page.evaluate(axeSource)
    } finally {
      await rb.cdp.send("Page.setBypassCSP", { enabled: false })
    }
  }
  const raw: unknown =
    theme === "light"
      ? await rb.page.evaluate(
          `window.axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(WCAG_TAGS)} } })`,
        )
      : await rb.page.evaluate(
          `window.axe.run(document, { runOnly: { type: "rule", values: ["color-contrast"] } })`,
        )
  return decodeAxeResults(raw)
}

export interface BrowserErrorCursor {
  errStart: number
  cspStart: number
  origStart: number
}

const snapshotErrorCursor = (rb: RehearsalBrowser): BrowserErrorCursor => ({
  errStart: rb.pageErrors.length,
  cspStart: rb.cspViolations.length,
  origStart: rb.unexpectedOrigins.length,
})

export interface AuditScreenOptions {
  readonly rb: RehearsalBrowser
  readonly errorCursor: BrowserErrorCursor
  readonly axeSource: string
  readonly outDir: string
  readonly fixture: PreviewFixture
  readonly surface: PreviewSurface
  readonly state: string
  readonly primarySelectors: ReadonlyArray<string>
  readonly requireAnyOf: ReadonlyArray<string>
  readonly checkDecision: boolean
  readonly checkSigning: boolean
  readonly checkPageHints: boolean
}

const FOCUS_STICKY_SELECTORS = [".top-edge", ".topbar", ".draft-bar", ".fab", ".g-fab", ".ask-foot", ".key-foot", ".tap-foot"]

const auditCurrentScreen = async (opts: AuditScreenOptions): Promise<ReadonlyArray<ScreenCheckRecord>> => {
  const { rb, errorCursor, fixture, surface, state, outDir } = opts
  const page = rb.page
  const records: Array<ScreenCheckRecord> = []
  const shotDir = join(outDir, "shots", fixture.id)
  mkdirSync(shotDir, { recursive: true })

  for (const vp of VIEWPORTS) {
    await page.setViewportSize({ width: vp.width, height: vp.height })
    for (const theme of THEMES) {
      await page.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" })
      await page.mouse.move(0, 0)
      await nextPaint(page)

      const defects: Array<LayoutDefect> = []

      // 1. Horizontal overflow
      const overflow = Schema.decodeUnknownSync(OverflowResultSchema)(await checkNoHorizontalOverflow(page))
      if (!overflow.ok) {
        defects.push({
          category: "horizontal-overflow",
          message: `scrollWidth ${overflow.scrollWidth}px exceeds innerWidth ${overflow.innerWidth}px`,
        })
      }

      // 2. Primary actions reachable and unobstructed
      const primary = Schema.decodeUnknownSync(PrimaryActionsResultSchema)(
        await checkPrimaryActionsReachable(page, {
          selectors: [...opts.primarySelectors],
          requireAnyOf: [...opts.requireAnyOf],
        }),
      )
      if (!primary.ok) {
        for (const f of primary.failures) {
          defects.push({
            category: "primary-action-unreachable",
            message: `${f.reason}${f.element !== undefined ? ` on ${f.element}` : ""}${f.coveredBy !== undefined ? ` (covered by ${f.coveredBy})` : ""}${f.ancestor !== undefined ? ` (clipped by ${f.ancestor})` : ""}`,
          })
        }
      }

      // 3. Text overlap
      const overlap = Schema.decodeUnknownSync(TextOverlapResultSchema)(await checkNoTextOverlap(page))
      if (!overlap.ok) {
        for (const f of overlap.failures) {
          defects.push({
            category: "text-overlap",
            message: `"${f.first}" overlaps "${f.second}" by ${f.overlapPx.width}×${f.overlapPx.height}px`,
          })
        }
      }

      // 4. Nested interactive controls
      const nested = Schema.decodeUnknownSync(NestedInteractiveSchema)(await checkNoNestedInteractive(page))
      if (nested.length > 0) {
        defects.push({
          category: "nested-interactive",
          message: nested.map((n) => `${n.nested} inside ${n.parent}`).join("; "),
        })
      }

      // 5. Theme-color meta parity
      const themeEdge = Schema.decodeUnknownSync(ThemeColorResultSchema)(await checkThemeColorMatchesTopEdge(page, theme))
      if (!themeEdge.ok) {
        defects.push({
          category: "theme-color",
          message: themeEdge.reason ?? `meta ${themeEdge.meta ?? "none"} (${themeEdge.metaRgb ?? ""}) !== .top-edge (${themeEdge.edgeRgb ?? ""})`,
        })
      }

      // 6. Phone-specific floors (16px inputs, 44px touch targets)
      if (vp.name === "phone") {
        const smallInputs = Schema.decodeUnknownSync(SmallInputsSchema)(await checkInputFontSizes(page, 16))
        if (smallInputs.length > 0) {
          defects.push({
            category: "input-font-size",
            message: smallInputs.map((i) => `${i.tag}${i.id !== null ? `#${i.id}` : ""} is ${i.fontSize}px (< 16px)`).join("; "),
          })
        }
        const rawWaivers = (surface === "gate" ? GATE_TOUCH_WAIVERS : VAULT_TOUCH_WAIVERS).map((w) => ({
          selector: w.selector,
          reason: w.reason,
        }))
        const touch = Schema.decodeUnknownSync(TouchTargetResultSchema)(
          await checkTouchTargets(page, {
            minSize: 43.5,
            waivers: rawWaivers,
          }),
        )
        if (touch.failures.length > 0) {
          defects.push({
            category: "touch-target",
            message: touch.failures
              .map((t) => `${t.reason}: ${t.tag}${t.id !== null ? `#${t.id}` : ""} "${t.text}" (${t.width ?? 0}×${t.height ?? 0}px)`)
              .join("; "),
          })
        }
      }

      // 7. Focus not obscured by sticky chrome: focus the first visible interactive control in main content.
      await page.evaluate(`(() => {
        const root = document.querySelector("#ceremony-main, #key-main, main") || document.body;
        const focusable = root.querySelector('button:not([disabled]), a[href], input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled]), summary');
        if (focusable instanceof HTMLElement && typeof focusable.checkVisibility === "function" && focusable.checkVisibility({ visibilityProperty: true })) {
          focusable.scrollIntoView({ block: "center", inline: "nearest" });
          focusable.focus({ preventScroll: true });
        }
      })()`)
      await nextPaint(page)
      const focusRes = Schema.decodeUnknownSync(FocusObscuredResultSchema)(
        await checkActiveFocusNotObscured(page, [...FOCUS_STICKY_SELECTORS]),
      )
      await page.evaluate(`if (document.activeElement instanceof HTMLElement) document.activeElement.blur()`)
      if (!focusRes.ok) {
        defects.push({
          category: "focus-obscured",
          message: `${focusRes.active ?? "activeElement"} obscured by ${focusRes.obscuredBy ?? "sticky bar"}`,
        })
      }

      // 8. Surface-specific design system invariants
      if (opts.checkDecision) {
        for (const msg of Schema.decodeUnknownSync(StringArraySchema)(await checkDecisionScreen(page))) {
          defects.push({ category: "decision-screen", message: msg })
        }
      }
      if (opts.checkSigning) {
        const signingIssues = Schema.decodeUnknownSync(NullableStringArraySchema)(await checkSigningReview(page))
        if (signingIssues !== null) {
          for (const msg of signingIssues) {
            defects.push({ category: "signing-review", message: msg })
          }
        }
      }
      if (opts.checkPageHints && theme === "light") {
        for (const msg of Schema.decodeUnknownSync(StringArraySchema)(await checkHints(page))) {
          defects.push({ category: "hint", message: msg })
        }
      }

      // 9. WCAG & color contrast via axe-core
      const axeRes = await runAxeOnPage(rb, opts.axeSource, theme)
      for (const v of axeRes.violations) {
        const targets = v.nodes.map((n) => n.target.join(" ")).join(", ")
        defects.push({ category: "axe", message: `${v.id}: ${v.help} (${targets})` })
      }

      // 10. Runtime errors / CSP / unexpected origins recorded since navigation or prior viewport/theme
      for (const err of rb.pageErrors.slice(errorCursor.errStart)) {
        defects.push({ category: "page-error", message: err })
      }
      errorCursor.errStart = rb.pageErrors.length
      for (const csp of rb.cspViolations.slice(errorCursor.cspStart)) {
        defects.push({ category: "csp", message: csp })
      }
      errorCursor.cspStart = rb.cspViolations.length
      for (const orig of rb.unexpectedOrigins.slice(errorCursor.origStart)) {
        defects.push({ category: "unexpected-origin", message: orig })
      }
      errorCursor.origStart = rb.unexpectedOrigins.length

      await page.evaluate("window.scrollTo(0, 0)")
      await nextPaint(page)
      const scrollHeight = Schema.decodeUnknownSync(Schema.Number)(await page.evaluate("document.documentElement.scrollHeight"))
      const shotName = `${surface}-${state}-${vp.name}-${theme}.png`
      const shotRelPath = `shots/${fixture.id}/${shotName}`
      await page.screenshot({ path: join(shotDir, shotName), fullPage: true })

      records.push({
        fixtureId: fixture.id,
        fixtureTitle: fixture.title,
        fixtureKind: fixture.kind,
        surface,
        state,
        viewport: vp.name,
        theme,
        url: page.url(),
        scrollWidth: overflow.scrollWidth,
        innerWidth: overflow.innerWidth,
        scrollHeight,
        primaryActionsChecked: primary.checked,
        axeViolationCount: axeRes.violations.length,
        screenshotRelPath: shotRelPath,
        defects,
      })
    }
  }

  await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
  return records
}

export interface RunUiPreviewOptions {
  readonly fixtures: ReadonlyArray<PreviewFixture>
  readonly outDir: string
  readonly surfaces?: "both" | PreviewSurface
  readonly skipBuild?: boolean
}

const enrollVirtualPasskeyAndSignIn = async (
  rb: RehearsalBrowser,
  vaultServer: VaultPreviewServer,
): Promise<void> => {
  await rb.page.goto(vaultOrigin, { waitUntil: "domcontentloaded" })
  const createdRaw: unknown = await rb.page.evaluate(`(async () => {
    const b64url = (buf) => {
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    };
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { id: "vault.test", name: "scro" },
        user: { id: new Uint8Array([1, 2, 3, 4]), name: "preview", displayName: "Preview" },
        challenge: new Uint8Array(32),
        pubKeyCredParams: [{ alg: -7, type: "public-key" }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
      },
    });
    if (!(cred instanceof PublicKeyCredential)) throw new Error("expected PublicKeyCredential");
    const resp = cred.response;
    if (!(resp instanceof AuthenticatorAttestationResponse)) throw new Error("expected AuthenticatorAttestationResponse");
    const spki = resp.getPublicKey();
    if (spki === null) throw new Error("virtual authenticator returned null public key");
    return { credential_id: cred.id, public_key: b64url(spki) };
  })()`)
  const created = Schema.decodeUnknownSync(PasskeyCreateResultSchema)(createdRaw)
  vaultServer.state.passkeys.push({
    credential_id: created.credential_id,
    name: "Preview passkey",
    public_key: created.public_key,
    alg: -7,
    kind: "unlocks",
    created_at: "2026-11-01T09:30:00Z",
  })

  // Sign into the Gate App using the real Vault sign-in ceremony + CDP virtual passkey.
  await rb.page.goto(`${gateOrigin}/login`, { waitUntil: "load" })
  const signInBtn = rb.page.getByRole("button", { name: "Sign in on the vault page" })
  await signInBtn.waitFor()
  await signInBtn.click()
  await rb.page.waitForURL((u) => u.origin === vaultOrigin)
  const approveSignIn = rb.page.locator("#ceremony-approve")
  await approveSignIn.waitFor({ state: "visible" })
  await approveSignIn.click()
  await rb.page.waitForURL((u) => u.origin === gateOrigin && u.pathname !== "/signin" && u.pathname !== "/login", {
    timeout: 15_000,
  })
}

const runApprovalFixture = async (input: {
  readonly fixture: ApprovalFixture
  readonly surfaces: ReadonlySet<PreviewSurface>
  readonly rb: RehearsalBrowser
  readonly axeSource: string
  readonly outDir: string
  readonly gatePort: number
  readonly seamSecret: string
  readonly database: string
  readonly vaultServer: VaultPreviewServer
}): Promise<ReadonlyArray<ScreenCheckRecord>> => {
  const { fixture, surfaces, rb, axeSource, outDir, gatePort, seamSecret, database, vaultServer } = input
  vaultServer.resetFixtureState()
  clearApprovalState(database)
  if (fixture.fetchMocks !== undefined) {
    vaultServer.state.fetchMocks = [...fixture.fetchMocks]
  }
  if (fixture.sshTargets !== undefined) {
    vaultServer.state.sshTargets = [...fixture.sshTargets]
  }
  if (fixture.policyOverride !== undefined) {
    seedPolicyOverride(database, fixture.gate, fixture.policyOverride)
  }

  const seeded: {
    readonly approvalId: string
    readonly requestId: string
    readonly intentObj: Readonly<Record<string, unknown>>
    readonly release?: () => Promise<void>
  } =
    fixture.authorize !== undefined
      ? await triggerAuthorizeFixture({ gatePort, seamSecret, database, fixture })
      : seedApprovalInDb(database, fixture)

  try {
    const reqFields = extractRequestFields(seeded.intentObj)
    const agentId = fixture.agentId ?? (typeof seeded.intentObj["agentId"] === "string" ? seeded.intentObj["agentId"] : "laptop-claude")
    vaultServer.state.requestRecords.set(seeded.requestId, {
      request_id: seeded.requestId,
      gate: fixture.gate,
      method: reqFields.method,
      url: reqFields.sentUrl,
      sent_url: reqFields.sentUrl,
      agent_id: agentId,
      ...(reqFields.instanceId === undefined ? {} : { instance_id: reqFields.instanceId }),
      agent_addr: fixture.agentAddr ?? "192.0.2.10",
      viewer_addr: fixture.viewerAddr ?? "198.51.100.20",
      body_hmac: reqFields.bodyHmac,
      body_truncated: reqFields.bodyTruncated,
      credential_ids: [reqFields.credentialId],
      ...(reqFields.signing === null ? {} : { signing: reqFields.signing }),
      arrived_at: isoUtc(Date.now() - 10_000),
      held: fixture.held ?? true,
      headers: fixture.requestHeaders ?? { "content-type": "application/json", "user-agent": "scro-preview/1.0" },
    })

    const records: Array<ScreenCheckRecord> = []
    const wantGate = surfaces.has("gate") && (fixture.surfaces === undefined || fixture.surfaces.includes("gate"))
    const wantVault = surfaces.has("vault") && (fixture.surfaces === undefined || fixture.surfaces.includes("vault"))

    if (wantGate) {
      const gateCursor = snapshotErrorCursor(rb)
      await rb.page.goto(`${gateOrigin}/approvals/${encodeURIComponent(seeded.approvalId)}`, { waitUntil: "load" })
      await waitForVisibleOrExplain(rb.page, ".ask .ask-foot", `${fixture.id} (gate)`)
      records.push(
        ...(await auditCurrentScreen({
          rb,
          errorCursor: gateCursor,
          axeSource,
          outDir,
          fixture,
          surface: "gate",
          state: "default",
          primarySelectors: [".ask-foot .ask-buttons button"],
          requireAnyOf: [".ask-foot .ask-buttons button"],
          checkDecision: true,
          checkSigning: false,
          checkPageHints: true,
        })),
      )

      if (fixture.checkDenyScreen === true) {
        const denyCursor = snapshotErrorCursor(rb)
        await rb.page.getByRole("button", { name: "Deny", exact: true }).click()
        await rb.page.locator(".ask.ask-no .ask-foot").waitFor({ state: "visible", timeout: 10_000 })
        records.push(
          ...(await auditCurrentScreen({
            rb,
            errorCursor: denyCursor,
            axeSource,
            outDir,
            fixture,
            surface: "gate",
            state: "deny",
            primarySelectors: [".ask-foot .ask-buttons button"],
            requireAnyOf: [".ask-foot .ask-buttons button"],
            checkDecision: true,
            checkSigning: false,
            checkPageHints: false,
          })),
        )
      }
    }

    if (wantVault) {
      await rb.page.goto("about:blank")
      const vaultCursor = snapshotErrorCursor(rb)
      await rb.page.goto(`${vaultOrigin}/#approval=${encodeURIComponent(seeded.approvalId)}`, { waitUntil: "load" })
      await waitForVisibleOrExplain(rb.page, "#ceremony-approve", `${fixture.id} (vault)`)
      records.push(
        ...(await auditCurrentScreen({
          rb,
          errorCursor: vaultCursor,
          axeSource,
          outDir,
          fixture,
          surface: "vault",
          state: "default",
          primarySelectors: ["#ceremony-approve"],
          requireAnyOf: ["#ceremony-approve"],
          checkDecision: false,
          checkSigning: true,
          checkPageHints: false,
        })),
      )
    }

    return records
  } finally {
    await seeded.release?.()
  }
}

const runCredentialOfferFixture = async (input: {
  readonly fixture: CredentialOfferFixture
  readonly surfaces: ReadonlySet<PreviewSurface>
  readonly rb: RehearsalBrowser
  readonly axeSource: string
  readonly outDir: string
  readonly vaultServer: VaultPreviewServer
}): Promise<ReadonlyArray<ScreenCheckRecord>> => {
  const { fixture, surfaces, rb, axeSource, outDir, vaultServer } = input
  vaultServer.resetFixtureState()
  if (fixture.storedCredentials !== undefined) {
    vaultServer.state.credentials = [...fixture.storedCredentials]
  }
  if (fixture.tokens !== undefined) {
    vaultServer.state.tokens = [...fixture.tokens]
  }
  if (fixture.presets !== undefined) {
    vaultServer.state.extraPresets = [...fixture.presets]
  }
  if (fixture.actionFailure !== undefined) {
    vaultServer.state.actionFailure = fixture.actionFailure
  }

  const offerId = randomB64u16()
  const now = Date.now()
  const spec = fixture.offer
  const presetTitle = spec.title ?? spec.preset
  vaultServer.state.offers.set(offerId, {
    offer_id: offerId,
    state: "waiting",
    preset: spec.preset,
    title: presetTitle,
    label: spec.label ?? "",
    folder: spec.folder ?? "",
    for: spec.for ?? ["laptop-claude"],
    regions: spec.regions ?? [],
    allow: spec.allow ?? [],
    drop_deny: spec.drop_deny ?? [],
    hosts: spec.hosts ?? [],
    deny: spec.deny ?? [],
    inject: spec.inject ?? [],
    env: spec.env ?? [],
    ...(spec.google_root === undefined ? {} : { google_root: spec.google_root }),
    ...(spec.azure_root === undefined ? {} : { azure_root: spec.azure_root }),
    gate: spec.gate ?? "",
    ...(spec.mcp_oauth === undefined ? {} : { mcp_oauth: spec.mcp_oauth }),
    replaces: spec.replaces ?? "",
    agent_id: spec.agent_id ?? "laptop-claude",
    token_id: "tok_preview_laptop01",
    token_label: spec.token_label ?? "dev laptop",
    agent_addr: spec.agent_addr ?? "192.0.2.10",
    sent_at: isoUtc(now - 15_000),
    expires_at: isoUtc(now + 10 * 60_000),
    sealed_sha256: createHash("sha256").update(`offer:${fixture.id}:${offerId}`).digest("hex"),
    length: spec.length ?? 40,
  })
  if (fixture.keyCheck !== undefined) {
    vaultServer.state.keyChecks.set(offerId, fixture.keyCheck)
  }

  const records: Array<ScreenCheckRecord> = []
  const wantVault = surfaces.has("vault") && (fixture.surfaces === undefined || fixture.surfaces.includes("vault"))
  const wantGate = surfaces.has("gate") && fixture.surfaces !== undefined && fixture.surfaces.includes("gate")

  if (wantVault) {
    await rb.page.goto("about:blank")
    const readyCursor = snapshotErrorCursor(rb)
    await rb.page.goto(`${vaultOrigin}/#offer=${encodeURIComponent(offerId)}`, { waitUntil: "load" })
    await waitForVisibleOrExplain(rb.page, "#key-store", `${fixture.id} (vault offer)`)
    // Wait for async key-check and challenge preparation to settle.
    await rb.page.waitForFunction(
      `(() => {
        const el = document.getElementById("key-check");
        return el !== null && !/Checking key against/.test(el.textContent || "");
      })()`,
      null,
      { timeout: 10_000 },
    )
    records.push(
      ...(await auditCurrentScreen({
        rb,
        errorCursor: readyCursor,
        axeSource,
        outDir,
        fixture,
        surface: "vault",
        state: "ready",
        primarySelectors: ["#key-store"],
        requireAnyOf: ["#key-store"],
        checkDecision: false,
        checkSigning: false,
        checkPageHints: false,
      })),
    )

    if (fixture.actionFailure !== undefined) {
      const failCursor = snapshotErrorCursor(rb)
      const widenBox = rb.page.locator("#key-widen")
      if ((await widenBox.count()) > 0 && (await widenBox.isVisible())) {
        await widenBox.check()
      }
      await rb.page.waitForFunction(
        `(() => {
          const btn = document.getElementById("key-store");
          return btn instanceof HTMLButtonElement && !btn.disabled;
        })()`,
        null,
        { timeout: 10_000 },
      )
      await rb.page.locator("#key-store").click()
      await rb.page.locator("#key-failed:not([hidden])").waitFor({ state: "visible", timeout: 15_000 })
      records.push(
        ...(await auditCurrentScreen({
          rb,
          errorCursor: failCursor,
          axeSource,
          outDir,
          fixture,
          surface: "vault",
          state: "failed",
          primarySelectors: ["#key-failed button", "#key-store"],
          requireAnyOf: ["#key-failed button"],
          checkDecision: false,
          checkSigning: false,
          checkPageHints: false,
        })),
      )
    }
  }

  if (wantGate) {
    vaultServer.state.notices = [
      {
        kind: "credential_offer",
        offer_id: offerId,
        preset: spec.preset,
        title: presetTitle,
        agent_id: spec.agent_id ?? "laptop-claude",
        replaces: spec.replaces ?? "",
        sent_at: isoUtc(now - 15_000),
        expires_at: isoUtc(now + 10 * 60_000),
      },
    ]
    const gateNoticeCursor = snapshotErrorCursor(rb)
    await rb.page.goto(`${gateOrigin}/`, { waitUntil: "load" })
    await rb.page.locator("main").waitFor({ state: "visible", timeout: 15_000 })
    records.push(
      ...(await auditCurrentScreen({
        rb,
        errorCursor: gateNoticeCursor,
        axeSource,
        outDir,
        fixture,
        surface: "gate",
        state: "default",
        primarySelectors: ["main a.button, main button"],
        requireAnyOf: [],
        checkDecision: false,
        checkSigning: false,
        checkPageHints: true,
      })),
    )
  }

  return records
}

const runCredentialRequestFixture = async (input: {
  readonly fixture: CredentialRequestFixture
  readonly surfaces: ReadonlySet<PreviewSurface>
  readonly rb: RehearsalBrowser
  readonly axeSource: string
  readonly outDir: string
  readonly vaultServer: VaultPreviewServer
}): Promise<ReadonlyArray<ScreenCheckRecord>> => {
  const { fixture, surfaces, rb, axeSource, outDir, vaultServer } = input
  vaultServer.resetFixtureState()
  if (fixture.storedCredentials !== undefined) {
    vaultServer.state.credentials = [...fixture.storedCredentials]
  }
  if (fixture.tokens !== undefined) {
    vaultServer.state.tokens = [...fixture.tokens]
  }
  if (fixture.presets !== undefined) {
    vaultServer.state.extraPresets = [...fixture.presets]
  }

  const requestId = randomB64u16()
  const now = Date.now()
  const spec = fixture.request
  const title = spec.title ?? spec.preset
  vaultServer.state.requests.set(requestId, {
    request_id: requestId,
    preset: spec.preset,
    title,
    secret_page: spec.secret_page ?? "",
    env: spec.env ?? [],
    credentials: [],
    release: [],
    decided: false,
    agent_id: spec.agent_id ?? "laptop-claude",
    token_id: spec.token_id ?? "tok_preview_laptop01",
    token_label: spec.token_label ?? "dev laptop",
    agent_addr: spec.agent_addr ?? "192.0.2.10",
    asked_at: isoUtc(now - 20_000),
    expires_at: isoUtc(now + 60 * 60_000),
    answered: false,
    credential_id: "",
    names_of: "",
  })

  const records: Array<ScreenCheckRecord> = []
  const wantVault = surfaces.has("vault") && (fixture.surfaces === undefined || fixture.surfaces.includes("vault"))

  if (wantVault) {
    await rb.page.goto("about:blank")
    const reqCursor = snapshotErrorCursor(rb)
    await rb.page.goto(`${vaultOrigin}/#request=${encodeURIComponent(requestId)}`, { waitUntil: "load" })
    await waitForVisibleOrExplain(rb.page, "#key-request-label", `${fixture.id} (vault request)`)
    records.push(
      ...(await auditCurrentScreen({
        rb,
        errorCursor: reqCursor,
        axeSource,
        outDir,
        fixture,
        surface: "vault",
        state: "waiting",
        primarySelectors: ["#key-paste-use", "#key-use-stored", "#key-command button"],
        requireAnyOf: ["#key-paste-use", "#key-command button"],
        checkDecision: false,
        checkSigning: false,
        checkPageHints: false,
      })),
    )
  }

  return records
}

export const runUiPreview = async (options: RunUiPreviewOptions): Promise<PreviewReport> => {
  const startedAt = Date.now()
  const outDir = resolve(options.outDir)
  mkdirSync(outDir, { recursive: true })
  const axeSource = readAxeSource()

  await ensureWebBuilt(options.skipBuild === true)

  const scratch = mkdtempSync(join(tmpdir(), "scro-ui-preview-"))
  const seamSecret = `preview-seam-${randomBytes(16).toString("hex")}`
  let vaultServer: VaultPreviewServer | undefined
  let gateServer: ChildProcess | undefined
  let rb: RehearsalBrowser | undefined
  const gateLogs: Array<string> = []

  const cleanup = async () => {
    await rb?.close().catch(() => undefined)
    await stopChild(gateServer)
    await vaultServer?.close().catch(() => undefined)
    rmSync(scratch, { recursive: true, force: true })
  }

  const onSignal = () => {
    void cleanup().finally(() => process.exit(130))
  }
  process.once("SIGINT", onSignal)
  process.once("SIGTERM", onSignal)

  try {
    vaultServer = await VaultPreviewServer.start({ seamSecret, gateOrigin, vaultOrigin })
    const gatePort = await freePort()
    vaultServer.setGatePort(gatePort)
    const database = join(scratch, "scro.db")
    gateServer = await startGateServer({
      port: gatePort,
      database,
      seamSecret,
      fetchUrl: `http://127.0.0.1:${vaultServer.port}`,
      onSpawn: (child) => {
        gateServer = child
      },
      onLog: (chunk) => gateLogs.push(chunk),
    })

    rb = await RehearsalBrowser.launch({
      workDir: scratch,
      mode: { kind: "local-bridge", gatePort, vaultPort: vaultServer.port },
      registerSecret: () => undefined,
    })

    await enrollVirtualPasskeyAndSignIn(rb, vaultServer)
    rb.assertNoBrowserErrors()

    const allowedSurfaces: ReadonlySet<PreviewSurface> =
      options.surfaces === "gate"
        ? new Set(["gate"])
        : options.surfaces === "vault"
          ? new Set(["vault"])
          : new Set(["gate", "vault"])

    const screens: Array<ScreenCheckRecord> = []
    for (const fixture of options.fixtures) {
      if (fixture.kind === "approval") {
        screens.push(
          ...(await runApprovalFixture({
            fixture,
            surfaces: allowedSurfaces,
            rb,
            axeSource,
            outDir,
            gatePort,
            seamSecret,
            database,
            vaultServer,
          })),
        )
      } else if (fixture.kind === "credential-offer") {
        screens.push(
          ...(await runCredentialOfferFixture({
            fixture,
            surfaces: allowedSurfaces,
            rb,
            axeSource,
            outDir,
            vaultServer,
          })),
        )
      } else {
        screens.push(
          ...(await runCredentialRequestFixture({
            fixture,
            surfaces: allowedSurfaces,
            rb,
            axeSource,
            outDir,
            vaultServer,
          })),
        )
      }
    }

    const defectCount = screens.reduce((acc, s) => acc + s.defects.length, 0)
    const report: PreviewReport = {
      schemaVersion: 1,
      generatedAt: new Date().toISOString(),
      outDir,
      fixtureCount: options.fixtures.length,
      screenCount: screens.length,
      defectCount,
      passed: defectCount === 0,
      durationMs: Date.now() - startedAt,
      screens,
    }
    writePreviewReport(report)
    if (report.passed) {
      rb.assertNoBrowserErrors()
    }
    return report
  } catch (error) {
    const tail = gateLogs.join("").slice(-2000)
    if (tail.trim().length > 0 && error instanceof Error) {
      error.message += `\n--- gate server log tail ---\n${tail}`
    }
    throw error
  } finally {
    process.removeListener("SIGINT", onSignal)
    process.removeListener("SIGTERM", onSignal)
    await cleanup()
  }
}
