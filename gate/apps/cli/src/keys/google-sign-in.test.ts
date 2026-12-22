/**
 * `scro key add google-workspace` and `scro key replace` on its credential:
 * the sign-in runs against a scripted browser and token endpoint, and the
 * fake agent host opens the offer as the vault page would.
 */
import { createHash } from "node:crypto"
import { readdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { driven } from "../driven-clock"
import { type Run, runCli, scriptedKeys } from "../run-cli"
import { type FakeKeyHostOptions, serveFakeKeyHost } from "./fake-key-host"
import { GoogleSignInWorld } from "./google-sign-in"
import { keyMachine } from "./test-machine"

const api = "https://www.googleapis.com/auth/"
const client = { client_id: "123-abc.apps.googleusercontent.com", client_secret: "GOCSPX-clientSecretAAAA" }
const refreshToken = "1//0refreshTokenBBBBBBBBBBBB"
const accessToken = "ya29.accessTokenCCCCCCCCCCCC"

const idToken = (claims: object) => ["{}", JSON.stringify(claims), "signature"].map((part) => Buffer.from(part).toString("base64url")).join(".")

/** Google's token answer that grants what the link asked for, `email` under its long name. */
const grantOf = (link: URL, change: object = {}) => ({
  access_token: accessToken,
  refresh_token: refreshToken,
  scope: (link.searchParams.get("scope") ?? "").replace(/\bemail\b/, `${api}userinfo.email`),
  id_token: idToken({ aud: client.client_id, email: "ana@example.com", email_verified: true }),
  ...change,
})

interface Google {
  /** What the browser does with the link; by default it consents. */
  readonly browse?: (link: URL, redirect: (query: Record<string, string>) => Promise<number>) => Promise<unknown>
  readonly answer?: (link: URL) => { readonly status: number; readonly body: object }
}

/** Runs `scro key ...args` with `google` as Google and the person's browser. */
const runKey = (args: ReadonlyArray<string>, google: Google = {}, host: FakeKeyHostOptions = {}, picked?: ReadonlyArray<string>, file: unknown = { installed: client }) =>
  Effect.gen(function* () {
    const fake = yield* serveFakeKeyHost(host)
    const machine = keyMachine()
    writeFileSync(join(machine.home, "client.json"), JSON.stringify(file))
    const keys = scriptedKeys(picked === undefined ? {} : { picked })
    const seen: { link: URL; form: URLSearchParams | undefined; statuses: Array<number> } = { link: new URL("about:blank"), form: undefined, statuses: [] }
    const world = GoogleSignInWorld.of({
      open: (url) =>
        Effect.promise(async () => {
          seen.link = new URL(url)
          const redirect = async (query: Record<string, string>) => {
            const res = await fetch(`${seen.link.searchParams.get("redirect_uri") ?? ""}/?${new URLSearchParams(query).toString()}`)
            seen.statuses.push(res.status)
            return res.status
          }
          await (google.browse ?? ((link, go) => go({ code: "4/theCode", state: link.searchParams.get("state") ?? "" })))(seen.link, redirect)
        }),
      token: (form) =>
        Effect.sync(() => {
          seen.form = form
          const { status, body } = google.answer?.(seen.link) ?? { status: 200, body: grantOf(seen.link) }
          return { status, text: JSON.stringify(body) }
        }),
    })
    const r = yield* driven(runCli({ url: fake.url, machine: machine.layer, keys: keys.layer }, "key", ...args)).pipe(
      Effect.provideService(GoogleSignInWorld, world),
    )
    return { r, world: fake.world, asked: keys.asked, machine, ...seen }
  })

const printed = (r: Run) => [...r.out, ...r.err].join("\n")
const add = ["add", "google-workspace", "--client", "client.json", "--label", "work"]
const access = ["--gmail", "modify", "--drive", "app-files", "--calendar", "none"]
const stored: FakeKeyHostOptions = {
  offerResult: () => ({
    status: 200,
    body: { state: "stored", credential_id: "google-workspace-k3n9x2ab", agents: ["buildbox"], env: ["GOG_ACCESS_TOKEN", "GOOGLE_WORKSPACE_CLI_TOKEN"] },
  }),
}

describe("scro key add google-workspace", () => {
  it.effect("signs in with PKCE, seals the root and sends the account and scopes, with nothing written to disk", () =>
    Effect.gen(function* () {
      const { r, world, link, form, machine } = yield* runKey([...add, ...access, "--for", "buildbox"], {}, stored)
      assert.strictEqual(r.code, 0, printed(r))
      const query = Object.fromEntries(link.searchParams)
      assert.strictEqual(link.origin + link.pathname, "https://accounts.google.com/o/oauth2/v2/auth")
      assert.strictEqual(query["scope"], `openid email ${api}gmail.modify ${api}drive.file`)
      assert.deepStrictEqual(
        [query["response_type"], query["access_type"], query["prompt"], query["code_challenge_method"], query["include_granted_scopes"]],
        ["code", "offline", "consent", "S256", undefined],
      )
      assert.match(query["redirect_uri"] ?? "", /^http:\/\/127\.0\.0\.1:\d+$/)
      assert.deepStrictEqual(Object.fromEntries(form ?? []), {
        grant_type: "authorization_code",
        code: "4/theCode",
        ...client,
        redirect_uri: query["redirect_uri"] ?? "",
        code_verifier: form?.get("code_verifier") ?? "",
      })
      assert.strictEqual(createHash("sha256").update(form?.get("code_verifier") ?? "").digest("base64url"), query["code_challenge"])

      assert.deepStrictEqual(JSON.parse(world.opened ?? ""), { type: "authorized_user", ...client, refresh_token: refreshToken })
      assert.deepStrictEqual(
        [world.offer?.["preset"], world.offer?.["regions"], world.offer?.["google_root"]],
        [
          "google-workspace",
          [],
          {
            type: "authorized_user",
            client_id: client.client_id,
            account: "ana@example.com",
            scopes: [`${api}drive.file`, `${api}gmail.modify`, `${api}userinfo.email`, "openid"],
          },
        ],
      )
      assert.include(r.out, "Signed in as ana@example.com with gmail.modify, drive.file.")
      assert.include(printed(r), 'tick "Use this client for an AI-powered agent"')
      assert.deepStrictEqual(r.out.slice(-2), [
        "gws and gog need no setup. For Google's SDKs, run scro setup google-workspace once on each machine.",
        "Keep client.json: when Google ends the sign-in, reconnect with scro key replace google-workspace-k3n9x2ab --client client.json.",
      ])
      for (const secret of [client.client_secret, refreshToken, accessToken, form?.get("code_verifier") ?? ""]) assert.notInclude(printed(r), secret)
      const files = readdirSync(machine.home, { recursive: true, withFileTypes: true }).filter((f) => f.isFile())
      for (const f of files) assert.notInclude(readFileSync(join(f.parentPath, f.name), "utf8"), refreshToken, f.name)
    }).pipe(Effect.scoped),
  )

  it.effect("asks at the terminal for each product no flag names, and never offers full mail access", () =>
    Effect.gen(function* () {
      const { r, asked, link } = yield* runKey([...add, "--drive", "none"], {}, stored, ["send", "events"])
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(asked, ["Gmail access for the agents", "Calendar access for the agents"])
      assert.strictEqual(link.searchParams.get("scope"), `openid email ${api}gmail.send ${api}calendar.events`)
      assert.notInclude(link.href, "mail.google.com")
    }).pipe(Effect.scoped),
  )

  it.effect("ignores a redirect whose state is not its own", () =>
    Effect.gen(function* () {
      const { r, form, statuses } = yield* runKey([...add, ...access], {
        browse: async (link, go) => {
          await go({ code: "4/planted", state: "guess" })
          await go({ code: "4/theCode", state: link.searchParams.get("state") ?? "" })
        },
      }, stored)
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual([statuses, form?.get("code")], [[404, 200], "4/theCode"])
    }).pipe(Effect.scoped),
  )

  it.effect("names the access the person left unticked and sends the rest", () =>
    Effect.gen(function* () {
      const { r, world } = yield* runKey([...add, ...access], { answer: (link) => ({ status: 200, body: grantOf(link, { scope: `openid ${api}gmail.modify` }) }) }, stored)
      assert.strictEqual(r.code, 0, printed(r))
      assert.include(r.out, "Google granted no Drive access: its box was not ticked. Sign in again to add it.")
      assert.deepInclude(world.offer?.["google_root"], { scopes: [`${api}gmail.modify`, "openid"] })
    }).pipe(Effect.scoped),
  )

  it.effect("sends nothing when Google refuses, names no account, or grants something else", () =>
    Effect.gen(function* () {
      const answers: ReadonlyArray<readonly [Google, string]> = [
        [{ browse: (link, go) => go({ error: "access_denied", state: link.searchParams.get("state") ?? "" }) }, "A Personal app takes only the account that made it"],
        [{ answer: () => ({ status: 400, body: { error: "invalid_client" } }) }, "Google refused the sign-in: invalid_client"],
        [{ answer: (l) => ({ status: 200, body: grantOf(l, { refresh_token: undefined }) }) }, "Google gave no refresh token"],
        [{ answer: (l) => ({ status: 200, body: grantOf(l, { id_token: idToken({ aud: client.client_id, email: "ana@example.com", email_verified: false }) }) }) }, "no verified email address"],
        [{ answer: (l) => ({ status: 200, body: grantOf(l, { id_token: idToken({ aud: "other", email: "ana@example.com", email_verified: true }) }) }) }, "no verified email address"],
        [{ answer: (l) => ({ status: 200, body: grantOf(l, { scope: "openid" }) }) }, "granted none of the access you picked"],
        [{ answer: (l) => ({ status: 200, body: grantOf(l, { scope: `${api}gmail.modify ${api}cloud-platform` }) }) }, `Google granted ${api}cloud-platform, which scro did not ask for`],
      ]
      for (const [google, reason] of answers) {
        const { r, world } = yield* runKey([...add, ...access], google)
        assert.strictEqual(r.code, 1, reason)
        assert.include(r.err.join("\n"), reason)
        assert.include(r.err.join("\n"), "Nothing was sent.")
        assert.isUndefined(world.offer)
        assert.notInclude(printed(r), refreshToken)
      }
    }).pipe(Effect.scoped),
  )

  it.effect("needs a Desktop app's client file, some access, and flags without a terminal", () =>
    Effect.gen(function* () {
      const cases: ReadonlyArray<readonly [ReadonlyArray<string>, unknown, RegExp]> = [
        [[...add, ...access], { web: client }, /is not a Desktop app's OAuth client/],
        [[...add, ...access], { installed: { client_id: client.client_id } }, /holds no client_id and client_secret/],
        [[...add, "--gmail", "none", "--drive", "none", "--calendar", "none"], { installed: client }, /no access picked/],
        [add, { installed: client }, /without a terminal, pass --gmail, --drive and --calendar/],
        [["add", "google-workspace", "--label", "work"], { installed: client }, /takes --client FILE, not --stdin/],
        [["add", "google-workspace", "--label", "work", "--gmail", "read"], { installed: client }, /go with --client FILE/],
        [["add", "typesafe", "--label", "work", "--client", "client.json"], { installed: client }, /--client goes with scro key add google-workspace/],
      ]
      for (const [args, file, reason] of cases) {
        const { r, world } = yield* runKey(args, {}, {}, undefined, file)
        assert.strictEqual(r.code, 1, printed(r))
        assert.match(r.err.join("\n"), reason)
        assert.isUndefined(world.offer)
      }
    }).pipe(Effect.scoped),
  )
})

describe("scro key replace on a google-workspace credential", () => {
  const check = (preset: string, secret_kind: string) => ({ check: { status: 200, body: { id: `${preset}-a1b2c3d4`, preset, label: "work", secret_kind } } })

  it.effect("signs in again and sends the new root with its account and scopes", () =>
    Effect.gen(function* () {
      const { r, world } = yield* runKey(["replace", "google-workspace-a1b2c3d4", "--client", "client.json", ...access], {}, {
        ...check("google-workspace", "google-workspace"),
        offerResult: () => ({ status: 200, body: { state: "stored", credential_id: "google-workspace-a1b2c3d4", agents: ["buildbox"], env: [] } }),
      })
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(world.offer?.["replaces"], "google-workspace-a1b2c3d4")
      assert.deepInclude(world.offer?.["google_root"], { type: "authorized_user", account: "ana@example.com" })
      assert.strictEqual(JSON.parse(world.opened ?? "").refresh_token, refreshToken)
    }).pipe(Effect.scoped),
  )

  it.effect("names --client when it is missing, and refuses it on another credential", () =>
    Effect.gen(function* () {
      const missing = yield* runKey(["replace", "google-workspace-a1b2c3d4"], {}, check("google-workspace", "google-workspace"))
      assert.deepStrictEqual([missing.r.code, missing.world.offer], [1, undefined])
      assert.include(missing.r.err.join("\n"), "scro key replace google-workspace-a1b2c3d4 --client FILE")
      const other = yield* runKey(["replace", "gemini-a1b2c3d4", "--client", "client.json"], {}, check("gemini", "secret"))
      assert.deepStrictEqual([other.r.code, other.world.offer], [1, undefined])
      assert.include(other.r.err.join("\n"), "--client goes with a google-workspace credential, and gemini-a1b2c3d4 is none")
    }).pipe(Effect.scoped),
  )
})
