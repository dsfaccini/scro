// Test-only helpers that drive the handlers the way the web pages and the proxy process do.
import { createHash } from "node:crypto"
import {
  canonicalJson,
  challengeDigest,
  defaultPolicy,
  grantScopeOf,
  type GrantWidth,
  type InMemoryResolverData,
  inMemoryResolver,
  type PullRequestInfo,
  parseCanonicalJson,
  parseIntent,
  type Policy,
  Resolver,
  type ResolverError,
  type RepoName,
} from "@scro/core/github"
import { githubBodyPreviewLimit } from "@scro/core"
import { Clock, Context, Deferred, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { TestClock } from "effect/testing"
import { ApprovalDetail, ApprovalQueue } from "../src/lib/approval-api"
import { getApproval, listApprovals } from "../src/server/approvals/handlers"
import { getNow } from "../src/server/now"
import { NowReply } from "../src/lib/now-api"
import { ApprovalSignals } from "../src/server/approvals/signals"
import { syncVaultBlocks } from "../src/server/approvals/vault-blocks"
import { appLayer } from "../src/server/app-layer"
import { authorize } from "../src/server/authorize/authorize"
import { type TelemetrySetting, WebConfig } from "../src/server/config"
import type { Gates } from "../src/server/gate-registry"
import { sha256Base64Url } from "../src/server/crypto"
import { GateFence } from "../src/server/fence"
import { OutboundFetch } from "../src/server/notify/notifier"
import { PolicySource } from "../src/server/policy/source"
import { githubModule } from "../src/server/github/gate"
import { ReadThrough } from "../src/server/github/read-through/resolver"
import { createPolicyDraft } from "../src/server/policy/handlers"
import { type ProxyCredential, ProxyCredentials } from "../src/server/proxy-credentials"
import { type ProxyPasskey, ProxyPasskeys, PasskeysUnavailable } from "../src/server/proxy-passkeys"
import { type ProxyNotice, ProxyNotices } from "../src/server/proxy-notices"
import { ProxyTokenExpiries, type TokenExpiry } from "../src/server/proxy-token-expiries"
import { ProxyRequestRecords } from "../src/server/proxy-request-records"
import { ProxyCounters } from "../src/server/telemetry/proxy-counters"
import { TelemetryEndpoint } from "../src/server/telemetry/service"
import type { ProxyCounterRead } from "@scro/core/telemetry"
import { type ProxySshTarget, ProxySshTargets } from "../src/server/proxy-ssh-targets"
import { ProxyVaultState, type VaultState } from "../src/server/proxy-vault-state"
import type { AppServices } from "../src/server/runtime"
import { finishSignIn, startSignIn } from "../src/server/signin"
import { vault } from "../src/server/vault/calls"
import { SoftwareAuthenticator } from "./software-authenticator"

/** The UI origin: what the pages' requests carry as `Origin`. */
export const origin = "http://localhost:3000"
/** The vault page's origin, `SCRO_GATE_VAULT_URL`'s; its host is every passkey's RP ID. */
export const vaultOrigin = "https://vault.example"
export const vaultHost = "vault.example"
export const brokerSecret = "test-authorizer-secret-0123456789abcdef"
export const ntfyUrl = "https://ntfy.example/scro"
/** `SCRO_GATE_PUSH_RELAY_URL` unless a test unsets it; the fake relay answers its `/v1/send`. */
export const relayUrl = "https://relay.example"

/** One outbound HTTP request: a Web Push, ntfy or push relay send. */
export interface SentRequest {
  readonly url: string
  readonly method: string
  readonly headers: Record<string, string>
  readonly body: string
  /** The fetch's `redirect`, when the sender set one. */
  readonly redirect?: RequestInit["redirect"]
}

/** What the auto-merge lookup answers for one PR; a missing `labels` is the PR's. */
type AutoMergeEntry = NonNullable<InMemoryResolverData["autoMerges"]>[number]

/**
 * What lies outside scro in a test: GitHub as the resolver sees it, the
 * policy, and the notification requests scro sent. Tests change `github`
 * between calls; `pushStatus` sets what push endpoints answer.
 */
export class TestWorld {
  github: InMemoryResolverData & {
    pullRequests: Array<PullRequestInfo & { readonly repo: RepoName; readonly number: number }>
    defaultBranches: Array<{ readonly repo: RepoName; readonly branch: string }>
    autoMerges: Array<AutoMergeEntry>
    mergeQueue: Array<{ readonly repo: RepoName; readonly number: number }>
    pullRequestFiles: NonNullable<InMemoryResolverData["pullRequestFiles"]>
  } = { pullRequests: [], defaultBranches: [], autoMerges: [], mergeQueue: [], pullRequestFiles: [] }
  readonly sent: Array<SentRequest> = []
  pushStatus = 201
  /** `SCRO_GATE_PROXY_CREDENTIAL_ID`; `undefined` is unset, as on a fresh deployment (C149). */
  configuredCredential: string | undefined = "github-main"
  /** The ntfy access token the gate posts with (`SCRO_GATE_NTFY_TOKEN`); none unless a test sets one. */
  ntfyToken: string | undefined = undefined
  /** The relay `SCRO_GATE_PUSH_RELAY_URL` resolves to; `undefined` is off, as when it is set to `off`. */
  pushRelay: string | undefined = relayUrl
  /** The gate's SQLite file; a test that starts the gate again over the same database names a file. */
  databasePath = ":memory:"
  /** What the fake push relay answers a `/v1/send` of the shape `push-relay.md` §4 gives, or `unreachable` to fail the fetch; any other shape gets its `400`. */
  relayAnswer: { readonly status: number; readonly body: unknown } | "unreachable" = { status: 200, body: { status: "sent" } }
  /** Lookups that fail, by name, as a spent GraphQL quota fails a GraphQL one. */
  readonly failing = new Map<"pullRequestAutoMerge" | "pullRequestInMergeQueue", ResolverError>()
  /** What the proxy process's credential read answers; `None` fails it, as a locked vault does. */
  proxyCredentials: Option.Option<ReadonlyArray<ProxyCredential>> = Option.none()
  /** What the proxy process's SSH target read answers; `None` fails it. */
  sshTargets: () => Option.Option<ReadonlyArray<ProxySshTarget>> = () => Option.some([])
  /** `SCRO_GATE_TELEMETRY`; unset unless a test sets it, as on a fresh deployment. */
  telemetry: TelemetrySetting | undefined = undefined
  /** Where telemetry sends; nowhere unless a test names an address, as in every build. */
  telemetryEndpoint: string | undefined = undefined
  /** What the telemetry endpoint answers, in turn; the last one stays. `null` fails the fetch. */
  telemetryAnswers: ReadonlyArray<number | null> = [204]
  /** `SCRO_GATE_ORIGIN`; an `https` one lets telemetry send. */
  origin: string = origin
  /** What the proxy process's counter read answers; `None` fails it. */
  counters: Option.Option<ProxyCounterRead> = Option.none()
  /** The ranges the counter read was asked for. */
  readonly counterReads: Array<readonly [since: number, until: number]> = []

  /** `"signed"` reads the signed policy in force, as production does. */
  constructor(readonly policy: Policy | "signed" = defaultPolicy(["octo"])) {}

  /** Bodies of the ntfy notifications sent so far. */
  get notices(): ReadonlyArray<string> {
    return this.sent.filter((r) => r.url === ntfyUrl).map((r) => r.body)
  }

  /**
   * Sets a PR, and, unless a test set them, the facts a merge's exclusions
   * read (approval-options §6.5): its head branch in the repo and no file
   * changed at its head, so a merge grant or rule covers it.
   */
  setPullRequest(pr: PullRequestInfo & { readonly repo: RepoName; readonly number: number }) {
    this.github.pullRequests = [...this.github.pullRequests.filter((p) => p.number !== pr.number || p.repo !== pr.repo), pr]
    const same = (p: { readonly repo: RepoName; readonly number: number }) => p.number === pr.number && p.repo === pr.repo
    if (!this.github.autoMerges.some(same)) {
      this.github.autoMerges = [...this.github.autoMerges, { repo: pr.repo, number: pr.number, state: "open", autoMerge: false, headRepo: pr.repo, headBranch: `pr-${pr.number}` }]
    }
    const files = this.github.pullRequestFiles
    if (!files.some(same) || files.some((f) => same(f) && f.headSha !== pr.headSha && f.paths.length === 0)) {
      const empty = { repo: pr.repo, number: pr.number, headSha: pr.headSha, changedFiles: 0, additions: 0, deletions: 0, paths: [], renamed: 0, complete: true }
      this.github.pullRequestFiles = [...files.filter((f) => !same(f)), empty]
    }
  }

  /** What the auto-merge lookup answers for one PR (D176). */
  setAutoMerge(pr: AutoMergeEntry) {
    this.github.autoMerges = [...this.github.autoMerges.filter((p) => p.number !== pr.number || p.repo !== pr.repo), pr]
  }
}

const worldResolver = (world: TestWorld) => {
  const current = () => inMemoryResolver(world.github)
  const failed = (lookup: "pullRequestAutoMerge" | "pullRequestInMergeQueue") => {
    const failure = world.failing.get(lookup)
    return failure === undefined ? undefined : Effect.fail(failure)
  }
  return ReadThrough.layerFixed(
    Resolver.of({
      node: (id) => Effect.suspend(() => current().node(id)),
      pullRequest: (repo, number) => Effect.suspend(() => current().pullRequest(repo, number)),
      issueLabels: (repo, number) => Effect.suspend(() => current().issueLabels(repo, number)),
      issueText: (repo, number) => Effect.suspend(() => current().issueText(repo, number)),
      defaultBranch: (repo) => Effect.suspend(() => current().defaultBranch(repo)),
      labelNames: (ids) => Effect.suspend(() => current().labelNames(ids)),
      release: (repo, id) => Effect.suspend(() => current().release(repo, id)),
      refCommit: (repo, ref) => Effect.suspend(() => current().refCommit(repo, ref)),
      commitExists: (repo, sha) => Effect.suspend(() => current().commitExists(repo, sha)),
      viewer: (repo) => Effect.suspend(() => current().viewer(repo)),
      pullRequestFiles: (repo, number) => Effect.suspend(() => current().pullRequestFiles(repo, number)),
      commitChecks: (repo, sha) => Effect.suspend(() => current().commitChecks(repo, sha)),
      compareBranch: (repo, branch, sha) => Effect.suspend(() => current().compareBranch(repo, branch, sha)),
      workflowRun: (repo, runId) => Effect.suspend(() => current().workflowRun(repo, runId)),
      workflowFile: (repo, id) => Effect.suspend(() => current().workflowFile(repo, id)),
      reviewAuthor: (repo, number, id) => Effect.suspend(() => current().reviewAuthor(repo, number, id)),
      commentAuthor: (repo, kind, id) => Effect.suspend(() => current().commentAuthor(repo, kind, id)),
      workflowFiles: (repo) => Effect.suspend(() => current().workflowFiles(repo)),
      ownerRepos: (owner) => Effect.suspend(() => current().ownerRepos(owner)),
      diff: (repo, base, head) => Effect.suspend(() => current().diff(repo, base, head)),
      variable: (ref) => Effect.suspend(() => current().variable(ref)),
      pullRequestAutoMerge: (repo, number) =>
        Effect.suspend(() => failed("pullRequestAutoMerge") ?? current().pullRequestAutoMerge(repo, number)),
      pullRequestInMergeQueue: (repo, number) =>
        Effect.suspend(() => failed("pullRequestInMergeQueue") ?? current().pullRequestInMergeQueue(repo, number)),
    }),
  )
}

/** The body of a push relay's `/v1/send` (`docs/design/push-relay.md` §4). */
export const RelaySend = Schema.Struct({
  relay_token: Schema.String,
  notice: Schema.String,
  level: Schema.Literals(["time-sensitive", "active"]),
  ttl: Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 86_400 })),
})

const worldOutbound = (world: TestWorld) =>
  Layer.succeed(
    OutboundFetch,
    OutboundFetch.of({
      fetch: async (url, init) => {
        const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
        const headers = Object.fromEntries(new Headers(init.headers).entries())
        world.sent.push({ url, method: init.method ?? "GET", headers, body, ...(init.redirect === undefined ? {} : { redirect: init.redirect }) })
        if (url === world.telemetryEndpoint) {
          const status = world.telemetryAnswers[Math.min(world.sent.filter((r) => r.url === url).length, world.telemetryAnswers.length) - 1]
          if (status === null || status === undefined) throw new TypeError("fetch failed")
          return new Response(null, { status })
        }
        if (url === `${relayUrl}/v1/send`) {
          const answer = world.relayAnswer
          if (answer === "unreachable") throw new TypeError("fetch failed")
          const shaped =
            headers["content-type"] === "application/json" &&
            Option.isSome(Schema.decodeUnknownOption(Schema.fromJsonString(RelaySend))(body))
          return shaped
            ? Response.json(answer.body, { status: answer.status })
            : Response.json({ error: "bad_request", message: "not a /v1/send body" }, { status: 400 })
        }
        return new Response(null, { status: url === ntfyUrl ? 200 : world.pushStatus })
      },
    }),
  )

/**
 * The proxy process's passkey list and vault state as a test holds them:
 * fresh for each build of the app layer. `available: false` makes every
 * passkey read fail, as before the first unlock; `state` is what the vault
 * state read answers, `None` failing it. It starts unlocked.
 */
export class TestVault extends Context.Service<
  TestVault,
  {
    readonly passkeys: Array<ProxyPasskey>
    available: boolean
    state: Option.Option<VaultState>
    /** What the notice read answers: `None` fails it, `"locked"` is the locked vault's 503. */
    notices: Option.Option<ReadonlyArray<ProxyNotice>> | "locked"
    /** What the token expiry read answers: `None` fails it. */
    tokens: Option.Option<ReadonlyArray<TokenExpiry>>
    /** The request ids whose record the proxy process no longer holds; it holds every other. `None` fails every request record read. */
    recordsGone: Option.Option<Set<string>>
  }
>()("scro/test/harness/TestVault") {}

/** The vault as a proxy process start leaves it: locked, and the passkey list unread until the first unlock. */
export const lockedSinceStart = (state: TestVault["Service"]) => {
  state.available = false
  state.state = Option.some({ vault: "locked", since: "2026-11-26T09:30:00Z", window_ends_at: null, locked_by: "start" })
}

const passkeysOf = (state: TestVault["Service"]) =>
  Layer.succeed(
    ProxyPasskeys,
    ProxyPasskeys.of({
      list: Effect.suspend(() =>
        state.available
          ? Effect.succeed([...state.passkeys])
          : Effect.fail(new PasskeysUnavailable({ detail: "the test fails the passkey read" })),
      ),
    }),
  )

/**
 * The app over a fresh in-memory database, with `world` outside it and a
 * fresh `TestVault`. With `brokerFetchUrl`, lookups go through the
 * read-through fetch to that broker (`fake-broker.ts`) instead of `world.github`.
 * With `gates`, the pages serve those gates instead of the ones `gates.ts` wires.
 */
export const worldLayer = (world: TestWorld, brokerFetchUrl?: string, gates?: Layer.Layer<Gates>) => {
  const testVault = Layer.sync(TestVault, () =>
    TestVault.of({
      passkeys: [],
      available: true,
      state: Option.some({ vault: "unlocked", since: "2026-11-26T09:30:00Z", window_ends_at: "2026-11-27T09:30:00Z", locked_by: null }),
      notices: Option.some([]),
      tokens: Option.some([]),
      recordsGone: Option.some(new Set<string>()),
    }),
  )
  const app = Layer.unwrap(
    Effect.gen(function* () {
      const state = yield* TestVault
      return appLayer(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: world.origin,
            ...(world.telemetry === undefined ? {} : { telemetry: world.telemetry }),
            databasePath: world.databasePath,
            seamSecret: Redacted.make(brokerSecret),
            ntfyUrl,
            ...(world.ntfyToken === undefined ? {} : { ntfyToken: Redacted.make(world.ntfyToken) }),
            ...(world.pushRelay === undefined ? {} : { pushRelayUrl: world.pushRelay }),
            vaultUrl: `${vaultOrigin}/`,
            // The proxy process's one credential, which `callFor` offers unless a test names others.
            ...(world.configuredCredential === undefined ? {} : { brokerCredentialId: world.configuredCredential }),
            ...(brokerFetchUrl === undefined ? {} : { brokerFetchUrl }),
          }),
        ),
        {
          ...(brokerFetchUrl === undefined ? { readThrough: worldResolver(world) } : {}),
          ...(world.policy === "signed" ? {} : { policy: PolicySource.layerFixed(world.policy) }),
          outbound: worldOutbound(world),
          passkeys: passkeysOf(state),
          vaultState: ProxyVaultState.layerFixed(() => state.state),
          notices: ProxyNotices.layerFixed(() => state.notices),
          tokenExpiries: ProxyTokenExpiries.layerFixed(() => state.tokens),
          requestRecords: ProxyRequestRecords.layerFixed((requestId) => Option.map(state.recordsGone, (gone) => !gone.has(requestId))),
          proxyCredentials: ProxyCredentials.layerFixed(() => world.proxyCredentials),
          proxySshTargets: ProxySshTargets.layerFixed(() => world.sshTargets()),
          proxyCounters: ProxyCounters.layerFixed((since, until) => {
            world.counterReads.push([since, until])
            return world.counters
          }),
          ...(world.telemetryEndpoint === undefined
            ? {}
            : { telemetryEndpoint: Layer.succeed(TelemetryEndpoint, TelemetryEndpoint.of({ url: Option.some(world.telemetryEndpoint) })) }),
          ...(gates === undefined ? {} : { gates }),
        },
      ).pipe(Layer.flatMap((ctx) => Layer.succeedContext(Context.omit(GateFence)(ctx))))
    }),
  )
  return app.pipe(Layer.provideMerge(testVault))
}

/** The app over a fresh in-memory database. */
export const testLayer = worldLayer(new TestWorld("signed"))

/** An authenticator on the approver device; it answers on the vault page's origin. */
export const newAuthenticator = (options: { readonly userVerified?: boolean } = {}) =>
  new SoftwareAuthenticator({ origin: vaultOrigin, ...options })

type Handler = (request: Request) => Effect.Effect<Response, never, Exclude<AppServices, GateFence>>

export interface Reply {
  readonly status: number
  readonly headers: Record<string, string>
  readonly body: unknown
  readonly setCookie: string | null
}

/**
 * A browser on the approver device, on the UI origin: one cookie jar,
 * same-origin requests. `get` and `post` build the request when the effect
 * runs, so an effect can run again and always sends the current cookies.
 */
export class TestBrowser {
  readonly cookies = new Map<string, string>()

  /** The session cookie, as `name=value`, or null when signed out. */
  get cookie(): string | null {
    const value = this.cookies.get("scro-session")
    return value === undefined ? null : `scro-session=${value}`
  }

  set cookie(pair: string | null) {
    if (pair === null) this.cookies.delete("scro-session")
    else this.cookies.set("scro-session", pair.replace(/^scro-session=/, ""))
  }

  get(handler: Handler, path: string, headers: Record<string, string> = {}) {
    return Effect.suspend(() =>
      this.#send(handler, new Request(`${origin}${path}`, { headers: { ...this.#headers(), ...headers } })),
    )
  }

  post(handler: Handler, path: string, body: unknown, headers: Record<string, string> = {}) {
    return Effect.suspend(() =>
      this.#send(
        handler,
        new Request(`${origin}${path}`, {
          method: "POST",
          headers: { ...this.#headers(), origin, "content-type": "application/json", ...headers },
          body: JSON.stringify(body),
        }),
      ),
    )
  }

  #headers(): Record<string, string> {
    return this.cookies.size === 0 ? {} : { cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ") }
  }

  #send(handler: Handler, request: Request) {
    return handler(request).pipe(
      Effect.flatMap((response) => {
        const setCookies = response.headers.getSetCookie()
        for (const setCookie of setCookies) {
          const [pair = ""] = setCookie.split(";")
          const at = pair.indexOf("=")
          const name = pair.slice(0, at)
          if (/Max-Age=0(;|$)/.test(setCookie)) this.cookies.delete(name)
          else this.cookies.set(name, pair.slice(at + 1))
        }
        return Effect.promise((): Promise<unknown> => response.json()).pipe(
          Effect.map((body): Reply => ({ status: response.status, headers: Object.fromEntries(response.headers.entries()), body, setCookie: setCookies[0] ?? null })),
        )
      }),
    )
  }
}

export const decode =
  <T>(schema: Schema.Decoder<T>) =>
  (reply: { readonly body: unknown }) =>
    Schema.decodeUnknownEffect(schema)(reply.body).pipe(Effect.orDie)

/**
 * The vault page calling the relay: `POST /v1/vault/{name}` with the seam
 * secret and the vault origin, as the proxy process forwards it.
 */
export const vaultCall = (name: string, body: unknown, headers: Record<string, string> = {}) =>
  Effect.suspend(() =>
    vault(
      new Request(`http://gate.internal/v1/vault/${name}`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${brokerSecret}`,
          "x-scro-vault-origin": vaultOrigin,
          "content-type": "application/json",
          ...headers,
        },
        body: JSON.stringify(body),
      }),
    ),
  ).pipe(
    Effect.flatMap((response) =>
      Effect.promise((): Promise<unknown> => response.json()).pipe(
        Effect.map((reply): Reply => ({ status: response.status, headers: Object.fromEntries(response.headers.entries()), body: reply, setCookie: null })),
      ),
    ),
  )

const Begun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
    context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })),
    view: Schema.optionalKey(Schema.Array(Schema.Struct({ title: Schema.String, items: Schema.Array(Schema.Struct({ ref: Schema.String, label: Schema.String, style: Schema.String })) }))),
    /** A policy version's summary: whether it loosens, and the loosening lines the vault page lists. */
    summary: Schema.optionalKey(Schema.Struct({ loosens: Schema.Boolean, loosening: Schema.Array(Schema.String) })),
    grant: Schema.optionalKey(
      Schema.NullOr(
        Schema.Struct({
          choices: Schema.Array(
            Schema.Struct({
              width: Schema.String,
              label: Schema.String,
              scope: Schema.String,
              cap: Schema.optionalKey(Schema.Struct({ minutes: Schema.Number, uses: Schema.Number })),
            }),
          ),
          chosen: Schema.NullOr(Schema.Struct({ width: Schema.String, minutes: Schema.Number })),
          durations: Schema.optionalKey(Schema.Array(Schema.Number)),
        }),
      ),
    ),
  }),
})
export type Begun = typeof Begun.Type

/** A begin call's answer, or the refusal when it is not `200`. */
export const begin = (name: string, body: unknown) =>
  Effect.gen(function* () {
    const reply = yield* vaultCall(name, body)
    if (reply.status !== 200) return Result.fail(reply)
    return Result.succeed(yield* decode(Begun)(reply))
  })

/**
 * Registers `authenticator` on the proxy process's list, as `vault.setup` or
 * `passkey.add` does on the vault page, and returns the listed passkey.
 */
export const enroll = (
  authenticator: SoftwareAuthenticator,
  kind: ProxyPasskey["kind"] = "unlocks",
  principalId?: ProxyPasskey["principal_id"],
) =>
  Effect.gen(function* () {
    const state = yield* TestVault
    const created = yield* Effect.promise(() =>
      authenticator.create({
        rp: { id: vaultHost, name: "scro" },
        user: { id: "Y3JhbQ", name: "scro", displayName: "scro" },
        challenge: "ZW5yb2xs",
        pubKeyCredParams: [{ alg: -7, type: "public-key" }],
      }),
    )
    const publicKey = created.response.publicKey
    if (publicKey === undefined) return yield* Effect.die("the authenticator gave no public key")
    const listed: ProxyPasskey = {
      credential_id: created.id,
      name: kind === "unlocks" ? "phone" : "runner",
      public_key: publicKey,
      alg: -7,
      kind,
      created_at: "2026-11-01T09:30:00Z",
      ...(principalId === undefined ? {} : { principal_id: principalId }),
    }
    state.passkeys.push(listed)
    return listed
  })

/** Takes `credentialId` off the proxy process's list, as `passkey.remove` does. */
export const unlist = (credentialId: string) =>
  Effect.gen(function* () {
    const state = yield* TestVault
    const at = state.passkeys.findIndex((p) => p.credential_id === credentialId)
    if (at >= 0) state.passkeys.splice(at, 1)
  })

/**
 * The vault page's tap: assertion options it builds itself from the digest
 * it computed, the vault host as RP ID and the proxy process's list.
 */
export const tap = (authenticator: SoftwareAuthenticator, challenge: string) =>
  Effect.gen(function* () {
    const state = yield* TestVault
    return yield* Effect.promise(() =>
      authenticator.get({
        challenge,
        rpId: vaultHost,
        allowCredentials: state.passkeys.map((p) => ({ id: p.credential_id, type: "public-key" })),
        userVerification: "required",
      }),
    )
  })

/** Runs a ceremony that signs `SHA-256(change)`: begin, tap, finish with `extra` beside the assertion. */
export const ceremony = (
  authenticator: SoftwareAuthenticator,
  name: "policy" | "unfreeze" | "signin",
  body: unknown,
  extra: Record<string, unknown> = {},
) =>
  Effect.gen(function* () {
    const begun = yield* begin(`${name}.begin`, body)
    if (Result.isFailure(begun)) return begun.failure
    const assertion = yield* tap(authenticator, sha256Base64Url(begun.success.model.signed.change))
    return yield* vaultCall(`${name}.finish`, { ceremony_id: begun.success.ceremony_id, ...extra, assertion })
  })

/** Signs in on the vault page (C18): start on the UI origin, tap, then trade the code. Returns the finish reply. */
export const signIn = (browser: TestBrowser, authenticator: SoftwareAuthenticator) =>
  Effect.gen(function* () {
    const started = yield* browser.post(startSignIn, "/api/signin/start", {})
    if (started.status !== 200) return started
    const { nonce } = yield* decode(Schema.Struct({ nonce: Schema.String }))(started)
    const finished = yield* ceremony(authenticator, "signin", { nonce })
    if (finished.status !== 200) return finished
    const { code } = yield* decode(Schema.Struct({ code: Schema.String }))(finished)
    return yield* browser.post(finishSignIn, "/api/signin/finish", { code })
  })

/** Puts `authenticator` on the proxy process's list as a passkey that unlocks, and signs `browser` in with it. */
export const setUp = (browser: TestBrowser, authenticator: SoftwareAuthenticator) =>
  Effect.gen(function* () {
    yield* enroll(authenticator)
    return yield* signIn(browser, authenticator)
  })

/**
 * Signs `policy` with `signer` as the version after `base`, the way the policy
 * page and the vault page do: a draft, then the vault ceremony. Returns the
 * first refusal, or the finish reply with `{ version }` as its body.
 */
export const signPolicy = (
  browser: TestBrowser,
  signer: SoftwareAuthenticator,
  input: { readonly base: number | null; readonly policy: unknown; readonly confirmLoosening?: boolean },
) =>
  Effect.gen(function* () {
    const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { base: input.base, policy: input.policy })
    if (draft.status !== 200) return draft
    return yield* signDraft(signer, draft, input.confirmLoosening ?? false)
  })

/** Signs the draft a `/api/policy/drafts` or `/api/proposals/draft` reply names, on the vault page. */
export const signDraft = (signer: SoftwareAuthenticator, draft: Reply, confirmLoosening: boolean) =>
  Effect.gen(function* () {
    const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(draft)
    const reply = yield* ceremony(signer, "policy", { draft_id: draftId }, { confirm_loosening: confirmLoosening })
    if (reply.status !== 200) return reply
    const { version } = yield* decode(Schema.Struct({ version: Schema.Int }))(reply)
    return { ...reply, body: { version } }
  })

/**
 * Makes the blocks the proxy process keeps these, each for an hour from now,
 * and reads them as the lock alerts' next poll does. Returns when they end.
 */
export const proxyBlocks = (...blocks: ReadonlyArray<{ readonly agentId: string; readonly instanceId?: string }>) =>
  Effect.gen(function* () {
    const vault = yield* TestVault
    const utcSeconds = (millis: number) => new Date(millis).toISOString().replace(/\.\d{3}Z$/, "Z")
    const now = yield* Clock.currentTimeMillis
    const ends_at = utcSeconds(now + 60 * 60_000)
    const listed = blocks.map(({ agentId, instanceId = "" }) => ({ agent_id: agentId, instance_id: instanceId, started_at: utcSeconds(now), ends_at }))
    vault.state = Option.map(vault.state, (state) => ({ ...state, blocks: listed }))
    if (Option.isSome(vault.state)) yield* syncVaultBlocks(vault.state.value)
    return Date.parse(ends_at)
  })

/** Lifts the freeze of a PR made at `frozenAt` on the vault page. */
export const liftFreeze = (signer: SoftwareAuthenticator, prRepo: string, pr: number, frozenAt: number) =>
  ceremony(signer, "unfreeze", { pr_repo: prRepo, pr, frozen_at: frozenAt })

/** Puts "phone" on the proxy process's list and returns the browser it signed in. */
export const setUpPhone = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  const reply = yield* setUp(browser, phone)
  if (reply.status !== 200) return yield* Effect.die(`setup failed with ${reply.status}`)
  return { browser, phone }
})

/**
 * Lets forked fibers run for a few event-loop turns. Use it only after
 * `holding`, for the turns from a held call's listen to its timer; never to
 * wait for a lookup or a digest, which take any number of turns.
 */
export const settle = Effect.promise(
  () =>
    new Promise<void>((resolve) => {
      let turns = 25
      const next = () => (turns-- === 0 ? resolve() : setImmediate(next))
      next()
    }),
)

/**
 * Runs `check` until it returns a value: now, then again each time a held
 * authorize call or a waiting agent starts to listen. What tests wait for (an
 * approval opened, a call holding) is true by the time its call listens. It
 * waits on that event, not a number of event-loop turns: a call computes its
 * digests with Web Crypto on libuv's thread pool, which a busy machine can
 * leave behind any number of turns.
 */
export const untilListened = <A, E, R>(check: Effect.Effect<Option.Option<A>, E, R>) =>
  Effect.gen(function* () {
    const signals = yield* ApprovalSignals
    for (;;) {
      const next = yield* signals.nextListen
      const result = yield* check
      if (Option.isSome(result)) return result.value
      yield* Deferred.await(next)
    }
  })

/**
 * Waits until `held` authorize calls are holding, then moves the clock past
 * the hold. A held call listens before it checks the approval and starts its
 * timer, so once it listens a few turns start the timer.
 */
export const runOutHold = (held = 1) =>
  Effect.gen(function* () {
    yield* holding(held)
    yield* settle
    yield* TestClock.adjust(githubModule.holdMillis)
  })

/** Waits until at least `held` authorize calls (or agent waits) listen. */
export const holding = (held: number) =>
  Effect.gen(function* () {
    const signals = yield* ApprovalSignals
    yield* untilListened(Effect.map(signals.listening, (n) => (n >= held ? Option.some(n) : Option.none())))
  })

/** A request as the agent sends it through the proxy process. */
export interface AgentRequest {
  readonly method: string
  readonly url: string
  readonly headers?: Record<string, string>
  /** A string goes as UTF-8; bytes, such as a git pack, go as they are. */
  readonly body?: string | Uint8Array
  readonly agentId?: string
  /** Proxy-verified instance id `jwt:<trust_id>:<key>`. */
  readonly instanceId?: string
  /** Untrusted display hint (WAG nickname, sandbox_name, or local session label). */
  readonly displayHint?: string
  /** The proxy process's candidate credentials; default `github-main` alone. */
  readonly candidates?: ReadonlyArray<string>
  /** The agent connection's peer IP the proxy process reports (its D114); default `192.0.2.10`. */
  readonly agentAddr?: string
}

let requestCounter = 0

/** The proxy process's authorize call for `request`, per the proxy process's docs/formats.md. */
export const callFor = (request: AgentRequest) => {
  const body = typeof request.body === "string" || request.body === undefined ? Buffer.from(request.body ?? "", "utf8") : Buffer.from(request.body)
  return {
    request_id: `req_${String(++requestCounter).padStart(22, "0")}`,
    gate: "github",
    agent_id: request.agentId ?? "laptop",
    ...(request.instanceId === undefined ? {} : { instance_id: request.instanceId }),
    ...(request.displayHint === undefined ? {} : { display_hint: request.displayHint }),
    agent_addr: request.agentAddr ?? "192.0.2.10",
    credential_ids: [...(request.candidates ?? ["github-main"])].sort(),
    credential_stamps: Object.fromEntries((request.candidates ?? ["github-main"]).map((id) => [id, "1".repeat(32)])),
    method: request.method,
    url: request.url,
    headers: request.headers ?? {
      accept: "application/vnd.github+json",
      "content-type": "application/json; charset=utf-8",
      "user-agent": "GitHub CLI 2.62.0",
      "x-github-api-version": "2022-11-28",
    },
    body_b64: body.subarray(0, githubBodyPreviewLimit).toString("base64url"),
    body_truncated: body.length > githubBodyPreviewLimit,
    body_sha256: createHash("sha256").update(body).digest("hex"),
    signing: null,
  }
}

/**
 * Sends a raw authorize call the way the proxy process does. `signal` aborts it, as
 * the proxy process does when the agent's connection closes (proxy D120).
 */
export const brokerPost = (payload: string, secret: string | null = brokerSecret, signal?: AbortSignal) =>
  authorize(
    new Request(`${origin}/v1/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(secret === null ? {} : { authorization: `Bearer ${secret}` }),
      },
      body: payload,
      ...(signal === undefined ? {} : { signal }),
    }),
  ).pipe(
    Effect.flatMap((response) =>
      Effect.promise((): Promise<unknown> => response.json()).pipe(
        Effect.map((body): Reply => ({ status: response.status, headers: Object.fromEntries(response.headers.entries()), body, setCookie: null })),
      ),
    ),
  )

export const AllowAnswer = Schema.Struct({
  decision: Schema.Literal("allow"),
  credential_id: Schema.String,
  request_hash: Schema.String,
})
export const DenyAnswer = Schema.Struct({
  decision: Schema.Literal("deny"),
  status: Schema.Number,
  content_type: Schema.String,
  body: Schema.String,
  pending_approval: Schema.Boolean,
})
export const Answer = Schema.Union([AllowAnswer, DenyAnswer])
export type Answer = typeof Answer.Type

const RestDeny = Schema.fromJsonString(Schema.Struct({ message: Schema.String }))
const GraphqlDeny = Schema.fromJsonString(
  Schema.Struct({ errors: Schema.NonEmptyArray(Schema.Struct({ message: Schema.String })) }),
)

/** The payloads of the pkt-lines in `bytes`, up to the first flush. */
const pktLines = (bytes: Buffer): ReadonlyArray<Buffer> => {
  const lines: Array<Buffer> = []
  let offset = 0
  while (offset + 4 <= bytes.length) {
    const length = Number.parseInt(bytes.subarray(offset, offset + 4).toString("latin1"), 16)
    if (!(length >= 4)) break
    lines.push(bytes.subarray(offset + 4, offset + length))
    offset += length
  }
  return lines
}

/**
 * What the agent reads of a deny, whatever its shape: a REST `message`, the
 * first GraphQL error, git's plain text, or the reason of each `ng` line of
 * a push rejection, side-band or not, one per line.
 */
export const denyReason = (answer: Answer): string => {
  if (answer.decision !== "deny") throw new Error(`expected deny, got ${answer.decision}`)
  if (answer.content_type === "application/x-git-receive-pack-result") {
    const packets = pktLines(Buffer.from(answer.body, "utf8"))
    const sideBand = packets[0]?.[0] === 1
    const report = sideBand ? pktLines(Buffer.concat(packets.map((p) => p.subarray(1)))) : packets
    return report
      .map((line) => line.toString("utf8").replace(/\n$/, ""))
      .filter((line) => line.startsWith("ng "))
      .map((line) => line.replace(/^ng \S+ /, ""))
      .join("\n")
  }
  if (answer.content_type.startsWith("text/plain")) return answer.body
  const graphql = Schema.decodeUnknownOption(GraphqlDeny)(answer.body)
  if (Option.isSome(graphql)) return graphql.value.errors[0].message
  return Schema.decodeUnknownSync(RestDeny)(answer.body).message
}

/** The proxy process's authorize call for `request`, decoded; `signal` aborts it. */
export const brokerCall = (request: AgentRequest, signal?: AbortSignal) =>
  brokerPost(JSON.stringify(callFor(request)), brokerSecret, signal).pipe(
    Effect.tap((reply) => (reply.status === 200 ? Effect.void : Effect.die(`authorize answered ${reply.status}`))),
    Effect.flatMap(decode(Answer)),
  )

/** The approval queue as the signed-in page sees it. */
export const queue = (browser: TestBrowser) =>
  browser.get(listApprovals, "/api/approvals").pipe(Effect.flatMap(decode(ApprovalQueue)))

/** The Now page's read (C226). */
export const nowRead = (browser: TestBrowser) => browser.get(getNow, "/api/now").pipe(Effect.flatMap(decode(NowReply)))

/** The approval page's data; `headers` as the reverse proxy adds them, e.g. `x-forwarded-for`. */
export const approvalDetail = (browser: TestBrowser, id: string, headers: Record<string, string> = {}) =>
  browser
    .get(getApproval, `/api/approval?id=${encodeURIComponent(id)}`, headers)
    .pipe(Effect.flatMap(decode(ApprovalDetail)))

/** The ids of every pending approval, once at least one exists. */
export const pendingApprovals = (browser: TestBrowser) =>
  untilListened(
    queue(browser).pipe(
      Effect.map((q) => {
        const ids = q.agents.flatMap((a) => a.approvals.map((x) => x.id))
        return ids.length > 0 ? Option.some(ids) : Option.none()
      }),
    ),
  )

/** The GitHub gate's grant widths, which a grant the model does not offer is built at. */
const githubWidths: ReadonlyArray<GrantWidth> = ["exact", "anyCommit", "anyPr", "wholeRepo"]

/**
 * Approves on the vault page: begins the ceremony, builds the grant the
 * person chose from the offered choice and its limit, computes the D50
 * challenge from the canonical intent and signs it with `authenticator`.
 * Returns the first refusal, or the finish reply.
 */
export const approve = (
  _browser: TestBrowser,
  authenticator: SoftwareAuthenticator,
  approvalId: string,
  grant?: { readonly minutes: number; readonly uses: number; readonly wholeRepo?: boolean; readonly width?: string; readonly groupId?: string },
  options?: { readonly supportsChoiceCap?: boolean; readonly clientCapabilities?: ReadonlyArray<string> },
) =>
  Effect.gen(function* () {
    const begun = yield* begin("approval.begin", {
      approval_id: approvalId,
      ...(options?.supportsChoiceCap === true ? { supports_choice_cap: true } : {}),
      ...(options?.clientCapabilities !== undefined ? { client_capabilities: options.clientCapabilities } : {}),
    })
    if (Result.isFailure(begun)) return begun.failure
    const { model, ceremony_id } = begun.success
    let grantText: string | null = null
    if (grant !== undefined) {
      const width = grant.width ?? (grant.wholeRepo === true ? "wholeRepo" : "exact")
      const choice = model.grant?.choices.find((c) => c.width === width)
      if (choice !== undefined) {
        const scope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(
          Result.getOrThrow(parseCanonicalJson(choice.scope)),
        )
        grantText = Result.getOrThrow(
          canonicalJson({
            ...scope,
            ...(grant.groupId === undefined ? {} : { groupId: grant.groupId }),
            limit: { minutes: grant.minutes, uses: grant.uses },
          }),
        )
      } else {
        // A grant the model does not offer: the page would not build it, a test may still send one.
        const intent = Result.getOrThrow(parseIntent(model.signed.change))
        const asked = intent.actions.find((a) => a.mode === "ask")
        const githubWidth = githubWidths.find((w) => w === width)
        const scope =
          asked === undefined || githubWidth === undefined
            ? undefined
            : grantScopeOf({ agentId: intent.agentId, action: asked, limit: { minutes: grant.minutes, uses: grant.uses }, width: githubWidth })
        grantText = scope === undefined ? null : Result.getOrThrow(canonicalJson(scope))
      }
    }
    const digest = yield* challengeDigest({
      intent: Result.getOrThrow(parseCanonicalJson(model.signed.change)),
      grantScope: grantText === null ? null : Result.getOrThrow(parseCanonicalJson(grantText)),
      nonce: Result.getOrThrow(Base64Url.decode(model.signed.nonce)),
    })
    const assertion = yield* tap(authenticator, Base64Url.encode(digest))
    return yield* vaultCall("approval.finish", { ceremony_id, grant: grantText, assertion })
  })
