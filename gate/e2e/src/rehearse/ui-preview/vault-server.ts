/**
 * Dual-purpose preview server for the real Vault Page (`proxy/internal/admin/assets/`)
 * and Gate fetch-listener contract (`/v1/passkeys`, `/v1/vault-state`, `/v1/notices`,
 * `/v1/fetch`, `/v1/devices/commit-reconcile`).
 *
 * Serves exact production Vault HTML/CSS/JS with production CSP headers, relays
 * `/v1/relay/{name}` directly to the running Gate process `/v1/vault/{name}`,
 * and injects fixture-specified credential offers, credential requests,
 * key-check outcomes, request records, and optional simulated action failures.
 */
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto"
import { readFileSync } from "node:fs"
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http"
import { extname, join } from "node:path"
import { Schema } from "effect"
import { b64u, canonicalBytes, challenge } from "../../../../../proxy/internal/admin/assets/vault.js"
import { repoRoot } from "../../paths"
import type {
  ActionFailureFixture,
  FetchMock,
  KeyCheckResult,
  PresetDefinition,
  StoredCredentialFixture,
  VaultTokenFixture,
} from "./schema"

const proxyAssetsDir = join(repoRoot, "..", "proxy", "internal", "admin", "assets")

const VAULT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "worker-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "require-trusted-types-for 'script'",
].join("; ")

const ASSET_MIME: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
}

const ALLOWED_ASSETS = new Set([
  "index.html",
  "app.js",
  "style.css",
  "vault.js",
  "device-key.js",
  "render-model.js",
  "ui-flows.js",
  "dotenv.js",
  "qr.js",
  "favicon.svg",
])

export const PREVIEW_VAULT_ID = "1".repeat(64)
export const PREVIEW_STAGED_WITNESS = "2".repeat(64)

const commitChainGenesis = (vaultId: string): string =>
  createHash("sha256").update(`scro/v1/commit-chain-genesis\x00${vaultId}\x001`).digest("hex")

export interface PreviewPasskey {
  readonly credential_id: string
  readonly name: string
  readonly public_key: string
  readonly alg: number
  readonly kind: "unlocks" | "approves only"
  readonly created_at: string
}

export interface PreviewRequestRecord {
  readonly request_id: string
  readonly gate: string
  readonly method: string
  readonly url: string
  readonly sent_url: string
  readonly agent_id: string
  readonly instance_id?: string
  readonly agent_addr: string
  readonly viewer_addr: string
  readonly body_hmac: string
  readonly body_truncated: boolean
  readonly credential_ids: ReadonlyArray<string>
  readonly signing?: Readonly<Record<string, unknown>> | null
  readonly arrived_at: string
  readonly held: boolean
  readonly headers: Readonly<Record<string, string>>
}

export interface PreviewOfferRecord {
  readonly offer_id: string
  readonly state: "waiting" | "stored"
  readonly preset: string
  readonly title: string
  readonly label: string
  readonly folder: string
  readonly for: ReadonlyArray<string>
  readonly regions: ReadonlyArray<string>
  readonly allow: ReadonlyArray<{ readonly host: string; readonly methods: ReadonlyArray<string>; readonly path: string }>
  readonly drop_deny: ReadonlyArray<{ readonly host: string; readonly methods: ReadonlyArray<string>; readonly path: string }>
  readonly hosts: ReadonlyArray<string>
  readonly deny: ReadonlyArray<{ readonly host: string; readonly methods: ReadonlyArray<string>; readonly path: string }>
  readonly inject: ReadonlyArray<{ readonly host: string; readonly scheme: string; readonly name?: string }>
  readonly env: ReadonlyArray<string>
  readonly google_root?: Readonly<Record<string, unknown>>
  readonly azure_root?: Readonly<Record<string, unknown>>
  readonly gate: string
  readonly mcp_oauth?: Readonly<Record<string, unknown>>
  readonly replaces: string
  readonly agent_id: string
  readonly token_id: string
  readonly token_label: string
  readonly agent_addr: string
  readonly sent_at: string
  readonly expires_at: string
  readonly sealed_sha256: string
  readonly length: number
}

export interface PreviewCredentialRequestRecord {
  readonly request_id: string
  readonly preset: string
  readonly title: string
  readonly secret_page: string
  readonly env: ReadonlyArray<string>
  readonly credentials: ReadonlyArray<string>
  readonly release: ReadonlyArray<string>
  readonly decided: boolean
  readonly agent_id: string
  readonly token_id: string
  readonly token_label: string
  readonly agent_addr: string
  readonly asked_at: string
  readonly expires_at: string
  readonly answered: boolean
  readonly credential_id: string
  readonly names_of: string
}

export const DEFAULT_PRESETS: ReadonlyArray<PresetDefinition> = [
  {
    name: "github",
    title: "GitHub",
    allow: [
      { host: "api.github.com", methods: ["GET", "POST", "PUT", "PATCH", "DELETE"], path: "/**" },
      { host: "github.com", methods: ["GET", "POST"], path: "/**/*.git/**" },
    ],
    ask: [],
    deny: [],
    inject: [{ host: "api.github.com", scheme: "bearer" }],
    env: ["GH_TOKEN", "GITHUB_TOKEN"],
    placeholder: "scro-github-placeholder",
    setup: [],
    host_env: [],
    gate: "github",
    secret_page: "https://github.com/settings/personal-access-tokens/new",
    host_params: {},
  },
  {
    name: "cloudflare",
    title: "Cloudflare",
    allow: [{ host: "api.cloudflare.com", methods: ["GET", "POST", "PUT", "PATCH", "DELETE"], path: "/client/v4/**" }],
    ask: [],
    deny: [
      { host: "api.cloudflare.com", methods: ["POST", "PUT", "PATCH", "DELETE"], path: "/client/v4/accounts/*/cfd_tunnel/**" },
      { host: "api.cloudflare.com", methods: ["POST", "PUT", "PATCH", "DELETE"], path: "/client/v4/user/tokens/**" },
    ],
    inject: [{ host: "api.cloudflare.com", scheme: "bearer" }],
    env: ["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"],
    placeholder: "scro-cloudflare-placeholder",
    setup: [],
    host_env: [],
    gate: "cloudflare",
    secret_page: "https://dash.cloudflare.com/profile/api-tokens",
    host_params: {},
  },
  {
    name: "aws",
    title: "AWS",
    allow: [{ host: "*.{r}.amazonaws.com", methods: ["GET", "POST", "PUT", "DELETE"], path: "/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "*.{r}.amazonaws.com", scheme: "sigv4" }],
    env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
    placeholder: "AKIAIOSFODNN7EXAMPLE",
    setup: [],
    host_env: [],
    gate: "aws",
    secret_page: "https://console.aws.amazon.com/iam/",
    host_params: { r: "^[a-z]{2}-[a-z]+-[0-9]$" },
  },
  {
    name: "gcp",
    title: "Google Cloud",
    allow: [{ host: "*.googleapis.com", methods: ["GET", "POST", "PUT", "PATCH", "DELETE"], path: "/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "*.googleapis.com", scheme: "bearer" }],
    env: ["GOOGLE_OAUTH_ACCESS_TOKEN"],
    placeholder: "scro-gcp-placeholder",
    setup: [],
    host_env: [],
    gate: "gcp",
    secret_page: "https://console.cloud.google.com/iam-admin/serviceaccounts",
    host_params: {},
  },
  {
    name: "azure",
    title: "Azure",
    allow: [{ host: "management.azure.com", methods: ["GET", "POST", "PUT", "PATCH", "DELETE"], path: "/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "management.azure.com", scheme: "bearer" }],
    env: ["AZURE_CLIENT_SECRET"],
    placeholder: "scro-azure-placeholder",
    setup: [],
    host_env: [],
    gate: "azure",
    secret_page: "https://portal.azure.com/",
    host_params: {},
  },
  {
    name: "slack",
    title: "Slack",
    allow: [{ host: "slack.com", methods: ["GET", "POST"], path: "/api/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "slack.com", scheme: "bearer" }],
    env: ["SLACK_BOT_TOKEN"],
    placeholder: "xoxb-scro-placeholder",
    setup: [],
    host_env: [],
    gate: "slack",
    secret_page: "https://api.slack.com/apps",
    host_params: {},
  },
  {
    name: "slack-user",
    title: "Slack (user token)",
    allow: [{ host: "slack.com", methods: ["GET", "POST"], path: "/api/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "slack.com", scheme: "bearer" }],
    env: ["SLACK_USER_TOKEN"],
    placeholder: "xoxp-scro-placeholder",
    setup: [],
    host_env: [],
    gate: "slack",
    secret_page: "https://api.slack.com/apps",
    host_params: {},
  },
  {
    name: "ss-broker",
    title: "Session Syncer broker",
    allow: [
      { host: "{h}", methods: ["GET"], path: "/v1/admin/machines" },
      { host: "{h}", methods: ["POST"], path: "/v1/admin/enroll" },
      { host: "{h}", methods: ["POST"], path: "/v1/admin/revoke" },
    ],
    ask: [],
    deny: [],
    inject: [{ host: "{h}", scheme: "bearer" }],
    env: ["SS_BROKER_ADMIN_TOKEN"],
    placeholder: "scro-ss-broker-placeholder",
    setup: [],
    host_env: [],
    gate: "ssbroker",
    secret_page: "",
    host_params: { h: "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.){1,8}[a-z]([a-z0-9-]{0,61}[a-z0-9])$" },
  },
  {
    name: "polar",
    title: "Polar",
    allow: [{ host: "api.polar.sh", methods: ["GET"], path: "/v1/**" }, { host: "api.polar.sh", methods: ["POST"], path: "/v1/refunds" }],
    ask: [],
    deny: [],
    inject: [{ host: "api.polar.sh", scheme: "bearer" }],
    env: ["POLAR_ACCESS_TOKEN"],
    placeholder: "scro-polar-placeholder",
    setup: [],
    host_env: [],
    gate: "polar",
    secret_page: "https://polar.sh/dashboard",
    host_params: {},
  },
  {
    name: "deepseek",
    title: "DeepSeek",
    allow: [{ host: "api.deepseek.com", methods: ["GET", "POST"], path: "/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "api.deepseek.com", scheme: "bearer" }],
    env: ["DEEPSEEK_API_KEY"],
    placeholder: "sk-scro-deepseek-placeholder",
    setup: [],
    host_env: [],
    gate: "",
    secret_page: "https://platform.deepseek.com/api_keys",
    host_params: {},
  },
  {
    name: "typesafe",
    title: "TypeSafe",
    allow: [{ host: "api.typesafe.ai", methods: ["GET", "POST"], path: "/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "api.typesafe.ai", scheme: "bearer" }],
    env: ["TYPESAFE_API_KEY"],
    placeholder: "ts-scro-placeholder",
    setup: [],
    host_env: [],
    gate: "",
    secret_page: "https://typesafe.ai/keys",
    host_params: {},
  },
  {
    name: "openai",
    title: "OpenAI",
    allow: [{ host: "api.openai.com", methods: ["GET", "POST"], path: "/v1/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "api.openai.com", scheme: "bearer" }],
    env: ["OPENAI_API_KEY"],
    placeholder: "sk-scro-openai-placeholder",
    setup: [],
    host_env: [],
    gate: "llm",
    secret_page: "https://platform.openai.com/api-keys",
    host_params: {},
  },
]

const ChallengeBodySchema = Schema.Struct({
  action: Schema.Unknown,
})

const readBody = (req: IncomingMessage): Promise<string> =>
  new Promise((resolve, reject) => {
    const chunks: Array<Buffer> = []
    req.on("data", (chunk: Buffer) => chunks.push(chunk))
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    req.on("error", reject)
  })

const writeJson = (res: ServerResponse, status: number, body: unknown): void => {
  const payload = JSON.stringify(body)
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    "content-security-policy": VAULT_CSP,
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
  })
  res.end(payload)
}

const isoUtc = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z")

export interface VaultPreviewServerState {
  passkeys: Array<PreviewPasskey>
  credentials: Array<StoredCredentialFixture>
  tokens: Array<VaultTokenFixture>
  offers: Map<string, PreviewOfferRecord>
  requests: Map<string, PreviewCredentialRequestRecord>
  requestRecords: Map<string, PreviewRequestRecord>
  keyChecks: Map<string, KeyCheckResult>
  defaultKeyCheck: KeyCheckResult
  actionFailure: ActionFailureFixture | null
  extraPresets: Array<PresetDefinition>
  fetchMocks: Array<FetchMock>
  sshTargets: Array<Record<string, unknown>>
  notices: Array<Record<string, unknown>>
}

export class VaultPreviewServer {
  readonly state: VaultPreviewServerState
  readonly sealKeyB64u: string
  #gatePort: number | null = null

  private constructor(
    readonly port: number,
    readonly seamSecret: string,
    readonly gateOrigin: string,
    readonly vaultOrigin: string,
    private readonly server: Server,
  ) {
    // Generate a valid P-256 uncompressed public key (65 bytes) as seal_key for Vault page HPKE helpers.
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
    const jwk = publicKey.export({ format: "jwk" })
    const x = Buffer.from(jwk.x ?? "", "base64url")
    const y = Buffer.from(jwk.y ?? "", "base64url")
    this.sealKeyB64u = b64u(Buffer.concat([Buffer.from([0x04]), x, y]))

    this.state = {
      passkeys: [],
      credentials: [
        { id: "github-main", label: "octo bot", gate: "github", group: "github", env: ["GH_TOKEN", "GITHUB_TOKEN"], updated_at: "2026-11-26T09:00:00Z" },
        { id: "cloudflare-main", label: "prod zone", gate: "cloudflare", group: "cloudflare", env: ["CLOUDFLARE_API_TOKEN"], updated_at: "2026-11-26T09:00:00Z" },
        { id: "aws-main", label: "prod aws", gate: "aws", group: "aws", env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"], updated_at: "2026-11-26T09:00:00Z" },
      ],
      tokens: [
        {
          id: "tok_preview_laptop01",
          agent_id: "laptop-claude",
          label: "dev laptop",
          credentials: ["github-main", "cloudflare-main", "aws-main"],
          created_at: "2026-11-20T09:00:00Z",
          expires_at: isoUtc(Date.now() + 14 * 24 * 60 * 60_000),
        },
        {
          id: "tok_preview_ci02",
          agent_id: "ci-runner",
          label: "build box",
          credentials: ["github-main"],
          created_at: "2026-11-21T09:00:00Z",
          expires_at: isoUtc(Date.now() + 14 * 24 * 60 * 60_000),
        },
      ],
      offers: new Map(),
      requests: new Map(),
      requestRecords: new Map(),
      keyChecks: new Map(),
      defaultKeyCheck: { status: "ok", summary: "Valid key." },
      actionFailure: null,
      extraPresets: [],
      fetchMocks: [],
      sshTargets: [],
      notices: [],
    }
  }

  setGatePort(port: number): void {
    this.#gatePort = port
  }

  resetFixtureState(): void {
    this.state.offers.clear()
    this.state.requests.clear()
    this.state.keyChecks.clear()
    this.state.defaultKeyCheck = { status: "ok", summary: "Valid key." }
    this.state.actionFailure = null
    this.state.extraPresets = []
    this.state.fetchMocks = []
    this.state.sshTargets = []
    this.state.notices = []
    this.state.credentials = [
      { id: "github-main", label: "octo bot", gate: "github", group: "github", env: ["GH_TOKEN", "GITHUB_TOKEN"], updated_at: "2026-11-26T09:00:00Z" },
      { id: "cloudflare-main", label: "prod zone", gate: "cloudflare", group: "cloudflare", env: ["CLOUDFLARE_API_TOKEN"], updated_at: "2026-11-26T09:00:00Z" },
      { id: "aws-main", label: "prod aws", gate: "aws", group: "aws", env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"], updated_at: "2026-11-26T09:00:00Z" },
    ]
    this.state.tokens = [
      {
        id: "tok_preview_laptop01",
        agent_id: "laptop-claude",
        label: "dev laptop",
        credentials: ["github-main", "cloudflare-main", "aws-main"],
        created_at: "2026-11-20T09:00:00Z",
        expires_at: isoUtc(Date.now() + 14 * 24 * 60 * 60_000),
      },
      {
        id: "tok_preview_ci02",
        agent_id: "ci-runner",
        label: "build box",
        credentials: ["github-main"],
        created_at: "2026-11-21T09:00:00Z",
        expires_at: isoUtc(Date.now() + 14 * 24 * 60 * 60_000),
      },
    ]
  }

  static async start(input: {
    readonly seamSecret: string
    readonly gateOrigin: string
    readonly vaultOrigin: string
  }): Promise<VaultPreviewServer> {
    let instance: VaultPreviewServer | undefined
    const server = createServer((req, res) => {
      if (instance === undefined) {
        res.writeHead(503).end()
        return
      }
      void instance.handle(req, res).catch((error) => {
        if (!res.headersSent) {
          writeJson(res, 500, { error: "internal", message: error instanceof Error ? error.message : String(error) })
        }
      })
    })
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject)
      server.listen(0, "127.0.0.1", () => resolve())
    })
    const addr = server.address()
    if (addr === null || typeof addr === "string") {
      throw new Error("VaultPreviewServer failed to bind TCP port")
    }
    instance = new VaultPreviewServer(addr.port, input.seamSecret, input.gateOrigin, input.vaultOrigin, server)
    return instance
  }

  async close(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.closeAllConnections()
      this.server.close(() => resolve())
    })
  }

  private isSeamCall(req: IncomingMessage): boolean {
    return req.headers.authorization === `Bearer ${this.seamSecret}`
  }

  private presetsList(): ReadonlyArray<PresetDefinition> {
    const byName = new Map<string, PresetDefinition>()
    for (const p of DEFAULT_PRESETS) byName.set(p.name, p)
    for (const p of this.state.extraPresets) byName.set(p.name, p)
    return [...byName.values()].map((p) => ({
      ...p,
      ask: p.ask ?? [],
      placeholder: p.placeholder ?? `scro-${p.name}-placeholder`,
      setup: p.setup ?? [],
      host_env: p.host_env ?? [],
      gate: p.gate ?? "",
      secret_page: p.secret_page ?? "",
      host_params: p.host_params ?? {},
    }))
  }

  private serveAsset(res: ServerResponse, filename: string): void {
    if (!ALLOWED_ASSETS.has(filename)) {
      writeJson(res, 404, { error: "not_found", message: "no such page asset" })
      return
    }
    const contentType = ASSET_MIME[extname(filename)] ?? "application/octet-stream"
    const bytes = readFileSync(join(proxyAssetsDir, filename))
    res.writeHead(200, {
      "content-type": contentType,
      "cache-control": "no-store",
      "content-security-policy": VAULT_CSP,
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      "x-robots-tag": "noindex, nofollow",
    })
    res.end(bytes)
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? "GET").toUpperCase()
    const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1")
    const pathname = parsedUrl.pathname

    // Static Vault page assets
    if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
      this.serveAsset(res, "index.html")
      return
    }
    if (method === "GET" && pathname === "/favicon.svg") {
      this.serveAsset(res, "favicon.svg")
      return
    }
    if (method === "GET" && pathname.startsWith("/assets/")) {
      this.serveAsset(res, pathname.slice("/assets/".length))
      return
    }
    if (method === "GET" && pathname === "/robots.txt") {
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" })
      res.end("User-agent: *\nDisallow: /\n")
      return
    }

    // ---- Gate fetch-listener routes (Bearer seam secret) ----
    if (this.isSeamCall(req)) {
      if (method === "GET" && pathname === "/v1/passkeys") {
        writeJson(res, 200, { passkeys: this.state.passkeys })
        return
      }
      if (method === "GET" && pathname === "/v1/vault-state") {
        writeJson(res, 200, {
          vault: "unlocked",
          since: "2026-11-26T09:30:00Z",
          window_ends_at: isoUtc(Date.now() + 8 * 60 * 60_000),
          locked_by: null,
          state_seq: 1,
          audit_records: 1,
          vault_id: PREVIEW_VAULT_ID,
          enforcement_mode: "staged",
          enforcement_generation: "0",
          global_signout_epoch: "1",
          fence_seq: "1",
          blocks_rev: "0",
          blocks: [],
        })
        return
      }
      if (method === "POST" && pathname === "/v1/devices/commit-reconcile") {
        writeJson(res, 200, {
          ok: true,
          vault_id: PREVIEW_VAULT_ID,
          enforcement_mode: "staged",
          enforcement_generation: "0",
          global_signout_epoch: "1",
          fence_seq: "1",
          fence_witness_hash: PREVIEW_STAGED_WITNESS,
          next_commit_seq: "1",
          gc_floor_commit_seq: "0",
          gc_floor_digest_chain: commitChainGenesis(PREVIEW_VAULT_ID),
          contiguous_acked_commit_seq: "0",
          unacked_class1_redos: [],
          unacked_terminal_gaps: [],
          retired_class2_entries: [],
          generation_boundaries: [],
          pending_acks: [],
          all_acks_recorded: true,
        })
        return
      }
      if (method === "GET" && pathname === "/v1/notices") {
        writeJson(res, 200, { notices: this.state.notices })
        return
      }
      if (method === "GET" && pathname === "/v1/token-expiries") {
        writeJson(res, 200, { tokens: [] })
        return
      }
      if (method === "GET" && pathname === "/v1/credentials") {
        writeJson(res, 200, {
          credentials: this.state.credentials.map((c) => ({
            id: c.id,
            gate: c.gate ?? "",
            group: c.group ?? c.gate ?? "",
            label: c.label ?? "",
          })),
        })
        return
      }
      if (method === "GET" && pathname === "/v1/ssh-targets") {
        writeJson(res, 200, { targets: this.state.sshTargets })
        return
      }
      if (method === "POST" && pathname === "/v1/fetch") {
        const envelope = await readBody(req)
        const matched = this.state.fetchMocks.find((m) => {
          const methodOk = m.method === undefined || envelope.includes(`"method":"${m.method.toUpperCase()}"`)
          return methodOk && envelope.includes(m.urlIncludes)
        })
        if (matched !== undefined) {
          const payloadText = typeof matched.body === "string" ? matched.body : JSON.stringify(matched.body)
          writeJson(res, 200, {
            status: matched.status,
            headers: {},
            body_b64: Buffer.from(payloadText, "utf8").toString("base64url"),
            credential_stamp: matched.credentialStamp ?? "1".repeat(32),
          })
          return
        }
        writeJson(res, 502, {})
        return
      }
      writeJson(res, 502, {})
      return
    }

    // ---- Vault Page API routes ----
    if (method === "GET" && pathname === "/v1/status") {
      writeJson(res, 200, {
        vault: "unlocked",
        window_ends_at: isoUtc(Date.now() + 8 * 60 * 60_000),
        setup_needed: false,
        max_window_s: 168 * 3600,
        max_token_ttl_s: 30 * 24 * 3600,
        gates: ["aws", "azure", "cloudflare", "fly", "gcp", "github", "googleworkspace", "hetzner", "llm", "mcp", "pg", "polar", "railway", "route", "slack", "ssbroker", "ssh"],
        passkeys: this.state.passkeys.map((p) => ({
          credential_id: p.credential_id,
          name: p.name,
          alg: p.alg,
          kind: p.kind,
          sign_count: 1,
          created_at: p.created_at,
        })),
        passkeys_verified: true,
        security_changes: [],
        state_seq: 1,
        token_set_credentials: "on",
        ui_origin: this.gateOrigin,
        passkey_offers: false,
        breach_canaries_enabled: false,
        proxy_port: 8080,
        ca_hash: "a1b2c3d4",
        ca_curve: "P-384",
        ca_sha256: "3".repeat(64),
        no_proxy: ["localhost", "127.0.0.1"],
        seal_key: this.sealKeyB64u,
        vault_id: PREVIEW_VAULT_ID,
        enforcement_mode: "staged",
        enforcement_generation: "0",
        global_signout_epoch: "1",
      })
      return
    }

    if (method === "GET" && pathname === "/v1/presets") {
      writeJson(res, 200, { presets: this.presetsList() })
      return
    }

    if (method === "GET" && pathname === "/v1/credentials") {
      writeJson(res, 200, {
        credentials: this.state.credentials.map((c) => ({
          id: c.id,
          label: c.label ?? "",
          folder: c.folder ?? "",
          gate: c.gate ?? "",
          group: c.group ?? c.gate ?? "",
          env: c.env ?? [],
          placeholder: c.placeholder ?? `scro-${c.id}`,
          allow: c.allow ?? [],
          ask: [],
          deny: c.deny ?? [],
          inject: c.inject ?? [],
          hint: {},
          azure: null,
          updated_at: c.updated_at ?? "2026-11-26T09:00:00Z",
        })),
        retired_credential_ids: [],
      })
      return
    }

    if (method === "GET" && pathname === "/v1/tokens") {
      writeJson(res, 200, {
        tokens: this.state.tokens.map((t) => ({
          id: t.id,
          agent_id: t.agent_id,
          label: t.label ?? "",
          credentials: t.credentials,
          source_cidrs: [],
          bind_first_use: false,
          alerts_s: [],
          created_at: t.created_at ?? "2026-11-20T09:00:00Z",
          expires_at: t.expires_at ?? isoUtc(Date.now() + 14 * 24 * 60 * 60_000),
          stamp: "1".repeat(32),
          canary_policy: "alert",
          sessions: [],
        })),
      })
      return
    }

    if (method === "GET" && pathname === "/v1/jwt-trusts") {
      writeJson(res, 200, { trusts: [] })
      return
    }
    if (method === "GET" && pathname === "/v1/blocks") {
      writeJson(res, 200, { blocks: [] })
      return
    }
    if (method === "GET" && pathname === "/v1/audit") {
      writeJson(res, 200, { records: [], has_more: false })
      return
    }
    if (method === "GET" && pathname === "/v1/passkey-offers") {
      writeJson(res, 200, { offers: [] })
      return
    }
    if (method === "GET" && pathname === "/v1/machine-offers") {
      writeJson(res, 200, { offers: [] })
      return
    }
    if (method === "GET" && pathname === "/v1/pg-targets") {
      writeJson(res, 200, { targets: [] })
      return
    }
    if (method === "GET" && pathname === "/v1/ssh-targets") {
      writeJson(res, 200, { ssh_targets: this.state.sshTargets })
      return
    }
    if (method === "GET" && pathname === "/v1/canaries") {
      writeJson(res, 200, { enabled: false, incidents: [], decoys: [] })
      return
    }
    if (method === "GET" && pathname === "/v1/devices") {
      writeJson(res, 200, { devices: [], pending_attempts: [] })
      return
    }

    if (method === "GET" && pathname === "/v1/credential-offers") {
      writeJson(res, 200, { offers: [...this.state.offers.values()] })
      return
    }
    if (method === "GET" && pathname.startsWith("/v1/credential-offers/")) {
      const offerId = decodeURIComponent(pathname.slice("/v1/credential-offers/".length))
      const offer = this.state.offers.get(offerId)
      if (offer === undefined) {
        writeJson(res, 404, { error: "not_found", message: "this key no longer waits" })
        return
      }
      writeJson(res, 200, offer)
      return
    }

    if (method === "GET" && pathname === "/v1/credential-requests") {
      writeJson(res, 200, { requests: [...this.state.requests.values()] })
      return
    }
    if (method === "GET" && pathname.startsWith("/v1/credential-requests/")) {
      const requestId = decodeURIComponent(pathname.slice("/v1/credential-requests/".length))
      const item = this.state.requests.get(requestId)
      if (item === undefined) {
        writeJson(res, 404, { error: "not_found", message: "this request is closed" })
        return
      }
      writeJson(res, 200, item)
      return
    }

    if (method === "POST" && pathname === "/v1/check-key") {
      const raw = await readBody(req)
      let offerId: string | undefined
      try {
        const parsed: unknown = JSON.parse(raw)
        if (typeof parsed === "object" && parsed !== null && "offer" in parsed && typeof parsed.offer === "string") {
          offerId = parsed.offer
        }
      } catch {
        // Use default check result
      }
      const result = (offerId !== undefined ? this.state.keyChecks.get(offerId) : undefined) ?? this.state.defaultKeyCheck
      writeJson(res, 200, result)
      return
    }

    if (method === "POST" && pathname === "/v1/challenges") {
      const raw = await readBody(req)
      const parsed = Schema.decodeUnknownSync(Schema.fromJsonString(ChallengeBodySchema))(raw)
      const nonce = new Uint8Array(randomBytes(32))
      const chBytes = await challenge(canonicalBytes(parsed.action), nonce)
      writeJson(res, 200, {
        nonce: b64u(nonce),
        challenge: b64u(chBytes),
        expires_at: isoUtc(Date.now() + 5 * 60_000),
      })
      return
    }

    if (method === "POST" && pathname === "/v1/actions") {
      if (this.state.actionFailure !== null) {
        writeJson(res, this.state.actionFailure.status ?? 409, {
          error: this.state.actionFailure.error,
          message: this.state.actionFailure.message,
        })
        return
      }
      writeJson(res, 200, { ok: true, id: "preview-stored", tokens: [] })
      return
    }

    if (method === "GET" && pathname.startsWith("/v1/requests/")) {
      const requestId = decodeURIComponent(pathname.slice("/v1/requests/".length))
      const record = this.state.requestRecords.get(requestId)
      if (record === undefined) {
        writeJson(res, 404, { error: "not_found", message: "no such request record" })
        return
      }
      writeJson(res, 200, record)
      return
    }

    // Relay `/v1/relay/{name}` directly to the live Gate App `/v1/vault/{name}`
    if (method === "POST" && pathname.startsWith("/v1/relay/")) {
      if (this.#gatePort === null) {
        writeJson(res, 503, { error: "gate_unavailable", message: "gate port not configured" })
        return
      }
      const relayName = pathname.slice("/v1/relay/".length)
      if (!/^[a-z0-9._-]+$/.test(relayName)) {
        writeJson(res, 400, { error: "bad_request", message: "invalid relay name" })
        return
      }
      const raw = await readBody(req)
      const upstream = await fetch(`http://127.0.0.1:${this.#gatePort}/v1/vault/${relayName}`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${this.seamSecret}`,
          "x-scro-vault-origin": this.vaultOrigin,
          "content-type": "application/json",
        },
        body: raw,
      })
      const text = await upstream.text()
      res.writeHead(upstream.status, {
        "content-type": upstream.headers.get("content-type") ?? "application/json",
        "cache-control": "no-store",
        "content-security-policy": VAULT_CSP,
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
      })
      res.end(text)
      return
    }

    writeJson(res, 404, { error: "not_found", message: `preview server has no route for ${method} ${pathname}` })
  }
}
