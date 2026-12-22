/**
 * The Google sign-in of `scro key add google-workspace` and `scro key
 * replace`: Google's flow for installed apps, with PKCE, a loopback redirect
 * and the person's own OAuth client
 * (https://developers.google.com/identity/protocols/oauth2/native-app). It
 * makes the Google root in memory and writes it nowhere. The proxy process
 * reads the account and the scopes from Google again when the person stores
 * the key; the ones here are what the vault page shows before the tap.
 */
import { spawn } from "node:child_process"
import { createHash, randomBytes, timingSafeEqual } from "node:crypto"
import { readFile, stat } from "node:fs/promises"
import { createServer } from "node:http"
import { request } from "node:https"
import { resolve } from "node:path"
import { Console, Context, Effect, Option, Schema } from "effect"
import { AgentMachine } from "../intake/source"
import { escapeTerminal as e } from "../terminal"
import { googleTokenUrl, jsonObject, maxRootBytes } from "./google-root"
import { KeyInput } from "./key-input"

const api = "https://www.googleapis.com/auth/"

/** What the person may give each product: the flag's value, the one scope it asks for, and the prompt's words. */
interface Access {
  readonly value: string
  readonly scope: string | undefined
  readonly title: string
}

const gmail: ReadonlyArray<Access> = [
  { value: "read", scope: `${api}gmail.readonly`, title: "Read mail and settings" },
  { value: "modify", scope: `${api}gmail.modify`, title: "Read, draft, organize, trash and send mail; never delete it permanently" },
  { value: "send", scope: `${api}gmail.send`, title: "Send mail only: no reading and no drafts" },
  { value: "none", scope: undefined, title: "No Gmail" },
]

const drive: ReadonlyArray<Access> = [
  { value: "read", scope: `${api}drive.readonly`, title: "Read every file" },
  { value: "app-files", scope: `${api}drive.file`, title: "Read and change only files this client made or was given" },
  { value: "full", scope: `${api}drive`, title: "Read, change, share and delete every file" },
  { value: "none", scope: undefined, title: "No Drive" },
]

const calendar: ReadonlyArray<Access> = [
  { value: "read", scope: `${api}calendar.readonly`, title: "Read calendars and events" },
  { value: "events", scope: `${api}calendar.events`, title: "Read and change events; never a calendar's sharing" },
  { value: "none", scope: undefined, title: "No Calendar" },
]

/** The values each product's flag takes. */
export const googleAccessValues = {
  gmail: gmail.map((a) => a.value),
  drive: drive.map((a) => a.value),
  calendar: calendar.map((a) => a.value),
}

/** The proxy process reads the account from the id token, which Google sends only for these. */
const identityScopes = ["openid", "email"]

/** What Google may name in its answer beside the scopes asked for: `email` comes back as `userinfo.email`. */
const identityAnswers = new Set([...identityScopes, "profile", `${api}userinfo.email`, `${api}userinfo.profile`])

/** The sign-in's flags; a product left out is asked for at the terminal. */
export interface GoogleSignInInput {
  /** The OAuth client's JSON file, as the Cloud console downloads it. */
  readonly client: string
  readonly gmail: string | undefined
  readonly drive: string | undefined
  readonly calendar: string | undefined
}

/** The flags that repeat `input` on a command line. */
export const googleSignInFlags = (input: GoogleSignInInput): ReadonlyArray<string> => [
  "--client",
  input.client,
  ...(input.gmail === undefined ? [] : ["--gmail", input.gmail]),
  ...(input.drive === undefined ? [] : ["--drive", input.drive]),
  ...(input.calendar === undefined ? [] : ["--calendar", input.calendar]),
]

/** What an offer of the preset google-workspace names of its root (`proxy/docs/formats.md`, "Google root offers"). */
export interface WorkspaceRootFacts {
  readonly type: "authorized_user"
  readonly client_id: string
  readonly account: string
  readonly scopes: ReadonlyArray<string>
}

/** Why there is no sign-in to send. */
export class GoogleSignInError extends Schema.TaggedError<GoogleSignInError>()("GoogleSignInError", { message: Schema.String }) {}

const fail = (message: string) => new GoogleSignInError({ message })

interface TokenAnswer {
  readonly status: number
  readonly text: string
}

const maxAnswerBytes = 64 << 10

/**
 * Posts to Google's token endpoint with no proxy: the proxy process answers
 * that host itself and refuses a real sign-in there. Bun's `fetch` would take
 * `HTTPS_PROXY`; its `node:https` takes no proxy from the environment.
 */
const postToken = (form: URLSearchParams) =>
  Effect.callback<TokenAnswer, GoogleSignInError>((resume) => {
    const unreachable = () => resume(Effect.fail(fail("could not reach Google's token endpoint, which the sign-in calls without the scro proxy")))
    const req = request(
      googleTokenUrl,
      { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, timeout: 30_000 },
      (res) => {
        const chunks: Array<Buffer> = []
        let size = 0
        res.on("data", (chunk: Buffer) => {
          size += chunk.length
          if (size > maxAnswerBytes) req.destroy(new Error("answer too large"))
          else chunks.push(chunk)
        })
        res.on("end", () => resume(Effect.succeed({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") })))
        res.on("error", unreachable)
      },
    )
    req.on("timeout", () => req.destroy(new Error("timeout")))
    req.on("error", unreachable)
    req.end(form.toString())
    return Effect.sync(() => req.destroy())
  })

/** Opens `url` in the person's browser when `env` is their desktop's; the printed link works either way. */
const openBrowser = (url: string, env: Readonly<Record<string, string>>) =>
  Effect.sync(() => {
    if (process.stdin.isTTY !== true || process.getuid?.() === 0 || "SSH_CONNECTION" in env) return
    const mac = process.platform === "darwin"
    if (!mac && !("DISPLAY" in env) && !("WAYLAND_DISPLAY" in env)) return
    const child = spawn(mac ? "open" : "xdg-open", [url], { stdio: "ignore", detached: true })
    child.on("error", () => {})
    child.unref()
  })

/** The person's browser and Google's token endpoint, which a test replaces. */
export const GoogleSignInWorld = Context.Reference<{
  readonly open: (url: string, env: Readonly<Record<string, string>>) => Effect.Effect<void>
  readonly token: (form: URLSearchParams) => Effect.Effect<TokenAnswer, GoogleSignInError>
}>("@scro/cli/keys/GoogleSignInWorld", { defaultValue: () => ({ open: openBrowser, token: postToken }) })

type Members = Readonly<Record<string, unknown>>

const Members = Schema.Record(Schema.String, Schema.Unknown)

const members = (text: string): Members => Option.getOrElse(jsonObject(text), (): Members => ({}))

const textOf = (m: Members, name: string): string => {
  const v = m[name]
  return typeof v === "string" ? v : ""
}

/** A client id the proxy process takes in an offer (`keybox.GoogleRoot.Check`). */
const clientIdShape = /^[A-Za-z0-9._@+-]{1,255}$/

/** The OAuth client in the file the Cloud console downloads, which holds a Desktop app's under `installed`. */
const readClient = (file: string) =>
  Effect.gen(function* () {
    const path = resolve((yield* AgentMachine).cwd, file)
    const text = yield* Effect.promise(async () => {
      const info = await stat(path).catch(() => undefined)
      if (info === undefined || !info.isFile() || info.size > maxRootBytes) return undefined
      return readFile(path, "utf8").catch(() => undefined)
    })
    if (text === undefined) return yield* fail(`${file} is no OAuth client file it can read`)
    const installed = Schema.decodeUnknownOption(Members)(members(text)["installed"])
    if (Option.isNone(installed)) {
      return yield* fail(
        `${file} is not a Desktop app's OAuth client. Make one of type Desktop app at https://console.cloud.google.com/auth/clients and download its JSON`,
      )
    }
    const id = textOf(installed.value, "client_id")
    const secret = textOf(installed.value, "client_secret")
    if (!clientIdShape.test(id) || secret === "") return yield* fail(`${file} holds no client_id and client_secret. Download the client's JSON again`)
    return { id, secret }
  })

/** The access of each product: its flag's, or the person's pick at the terminal. */
const pickAccess = (input: GoogleSignInInput) =>
  Effect.gen(function* () {
    const keys = yield* KeyInput
    const picked: Array<{ readonly name: string; readonly scope: string }> = []
    for (const { name, given, choices } of [
      { name: "Gmail", given: input.gmail, choices: gmail },
      { name: "Drive", given: input.drive, choices: drive },
      { name: "Calendar", given: input.calendar, choices: calendar },
    ]) {
      const value =
        given ??
        (yield* keys.chooseAgent(`${name} access for the agents`, choices).pipe(
          Effect.mapError((error) =>
            fail(error.reason === "no_terminal" ? "without a terminal, pass --gmail, --drive and --calendar, each with none for no access" : "stopped"),
          ),
        ))
      const scope = choices.find((c) => c.value === value)?.scope
      if (scope !== undefined) picked.push({ name, scope })
    }
    if (picked.length === 0) return yield* fail("no access picked: give the agents Gmail, Drive or Calendar")
    return picked
  })

const sameText = (a: string, b: string) => {
  const [x, y] = [Buffer.from(a), Buffer.from(b)]
  return x.length === y.length && timingSafeEqual(x, y)
}

type Redirected = { readonly code: string } | { readonly error: string }

/** How long the sign-in waits for the person, as long as a credential offer waits. */
const signInMillis = 10 * 60_000

/** Serves the loopback redirect until the scope closes: its URI, and Google's answer. A request with another `state` changes nothing. */
const serveRedirect = (state: string) =>
  Effect.gen(function* () {
    const { promise, resolve: settle } = Promise.withResolvers<Redirected>()
    const server = createServer((req, res) => {
      const url = URL.parse(req.url ?? "", "http://127.0.0.1")
      const query = url?.searchParams
      const code = query?.get("code") ?? ""
      const error = query?.get("error") ?? ""
      const ours = req.method === "GET" && url?.pathname === "/" && sameText(query?.get("state") ?? "", state) && (code !== "" || error !== "")
      res.writeHead(ours ? 200 : 404, {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        connection: "close",
      })
      res.end(ours ? "scro has Google's answer. Close this tab and go back to your terminal.\n" : "Not found.\n")
      if (ours) settle(error === "" ? { code } : { error })
    })
    const deaf = "could not listen on 127.0.0.1 for Google's answer"
    yield* Effect.acquireRelease(
      Effect.callback<void, GoogleSignInError>((resume) => {
        server.once("error", () => resume(Effect.fail(fail(deaf))))
        server.listen(0, "127.0.0.1", () => resume(Effect.void))
      }),
      () => Effect.sync(() => server.close()),
    )
    // A real timer: the wait is on the person, not between polls.
    const timer = setTimeout(() => settle({ error: "timeout" }), signInMillis)
    yield* Effect.addFinalizer(() => Effect.sync(() => clearTimeout(timer)))
    const address = server.address()
    if (address === null || typeof address === "string") return yield* fail(deaf)
    return { uri: `http://127.0.0.1:${address.port}`, answer: Effect.promise(() => promise) }
  })

/** The verified email address of an id token for `clientId`, as the proxy process reads it (`gcp.parseGrant`). */
const accountOf = (idToken: string, clientId: string): string => {
  const parts = idToken.split(".")
  if (parts.length !== 3) return ""
  const claims = members(Buffer.from(parts[1] ?? "", "base64url").toString("utf8"))
  return textOf(claims, "aud") === clientId && claims["email_verified"] === true ? textOf(claims, "email") : ""
}

const refusedSignIn = (error: string): string => {
  switch (error) {
    case "timeout":
      return "Google gave no answer within 10 minutes"
    case "access_denied":
      return "Google answered access_denied: you declined, or the client does not take this account. A Personal app takes only the account that made it"
    default:
      return `Google refused the sign-in: ${error.slice(0, 100)}`
  }
}

/**
 * Signs the person in with their OAuth client: the Google root's bytes, which
 * the caller zeroes, and what the offer names of it.
 */
export const googleSignIn = (input: GoogleSignInInput) =>
  Effect.gen(function* () {
    const world = yield* GoogleSignInWorld
    const machine = yield* AgentMachine
    const client = yield* readClient(input.client)
    const asked = yield* pickAccess(input)
    const verifier = randomBytes(32).toString("base64url")
    const state = randomBytes(32).toString("base64url")
    const redirect = yield* serveRedirect(state)
    const link = new URL("https://accounts.google.com/o/oauth2/v2/auth")
    link.search = new URLSearchParams({
      client_id: client.id,
      redirect_uri: redirect.uri,
      response_type: "code",
      scope: [...identityScopes, ...asked.map((a) => a.scope)].join(" "),
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state,
      // A refresh token at every sign-in, not at the first alone.
      access_type: "offline",
      prompt: "consent",
    }).toString()
    yield* Console.log('On this client\'s page in the Cloud console, tick "Use this client for an AI-powered agent" if it is not ticked.')
    yield* Console.log(`Sign in to Google in a browser on this computer:\n${link.href}`)
    yield* world.open(link.href, machine.env)
    const answer = yield* redirect.answer
    if ("error" in answer) return yield* fail(refusedSignIn(answer.error))
    const { status, text } = yield* world.token(
      new URLSearchParams({
        grant_type: "authorization_code",
        code: answer.code,
        client_id: client.id,
        client_secret: client.secret,
        redirect_uri: redirect.uri,
        code_verifier: verifier,
      }),
    )
    const granted = members(text)
    if (status !== 200) return yield* fail(refusedSignIn(textOf(granted, "error") || `status ${status}`))
    const refreshToken = textOf(granted, "refresh_token")
    if (refreshToken === "") return yield* fail("Google gave no refresh token")
    const account = accountOf(textOf(granted, "id_token"), client.id)
    if (account === "") return yield* fail("Google named no verified email address for this sign-in")
    const scopes = [...new Set(textOf(granted, "scope").split(" ").filter((s) => s !== ""))].sort()
    const extra = scopes.find((s) => !identityAnswers.has(s) && !asked.some((a) => a.scope === s))
    if (extra !== undefined) return yield* fail(`Google granted ${extra}, which scro did not ask for`)
    const given = asked.filter((a) => scopes.includes(a.scope))
    if (given.length === 0) return yield* fail("Google granted none of the access you picked: tick its boxes on Google's page")
    for (const { name } of asked.filter((a) => !given.includes(a))) {
      yield* Console.log(`Google granted no ${name} access: its box was not ticked. Sign in again to add it.`)
    }
    yield* Console.log(`Signed in as ${e(account)} with ${given.map((a) => a.scope.slice(api.length)).join(", ")}.`)
    const facts: WorkspaceRootFacts = { type: "authorized_user", client_id: client.id, account, scopes }
    const secret = new TextEncoder().encode(
      JSON.stringify({ type: "authorized_user", client_id: client.id, client_secret: client.secret, refresh_token: refreshToken }),
    )
    return { secret, facts }
  }).pipe(Effect.scoped)
