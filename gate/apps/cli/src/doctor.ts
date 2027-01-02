/**
 * `scro doctor`: the bypasses left on the agent machine (C156) — real tokens,
 * GitHub and Railway SSH configs and remotes, WireGuard peer keys, and remote
 * MCP servers and bridges. Each reaches its service without scro's gates. It
 * reads where `scro key import` reads, plus the environment, shell rc files,
 * CLI credential files, git's config files, `~/.ssh/config` and agent
 * harnesses' MCP configs, and never writes, sends or prints a secret value.
 */
import { execFile } from "node:child_process"
import { X509Certificate } from "node:crypto"
import { closeSync, constants, fstatSync, openSync, readSync, type Stats } from "node:fs"
import { access, lstat, open, readdir, readFile, realpath, stat } from "node:fs/promises"
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path"
import { Effect, Option, Schema } from "effect"
import { parse as parseYaml } from "yaml"
import { readConfinementConfig } from "./confinement/config"
import { resolveBwrapBinary } from "./confinement/preflight"
import { SEATBELT_BINARY } from "./confinement/seatbelt"
import { parseForwarderProxyUrl } from "./forwarder/session-client"
import { defaultForwarderPaths, readForwarderStatus } from "./forwarder/store"
import type { ServiceCheck } from "./gateway/setup"
import { AgentMachine, type Candidate, type CredentialSource, type Discovery, displayPath, lineRanges } from "./intake/source"
import { awsSource } from "./intake/sources/aws"
import { dotenvSource } from "./intake/sources/dotenv"
import { ghHostsLogoutFixForEnv, ghLogoutForEnv, ghSource } from "./intake/sources/gh"
import { cargoSource, npmSource, pypiSource } from "./intake/sources/registries"
import { isPlaceholder } from "./intake/wire"
import { LaptopConfigSchema, readLaptopLaunchConfig } from "./laptop/store"
import { gitCredentialLines, proxyUrlOf, readEnvFile, storedAgentIdShape } from "./keys/env-file"
import { googleSecrets, googleType, jsonObject } from "./keys/google-root"
import { createPrivateGroupChecker, type GroupDatabase, isDirectoryWritableByOthers } from "./keys/setup-trust"
import { envFileOf, sessionLabelShape } from "./run"
import { defaultLaptopPaths, type LaptopPaths } from "./system-services"
import { adcPath, gcloudConfigDir } from "./setup/gcloud-config"
import { workspaceTokenNames } from "./setup/google-workspace"
import { cfLogoutWithheldFix, wranglerLogoutWithheldFix } from "./shims/cloudflare"
import { gcloudRevokeWithheldFix } from "./shims/gcloud"
import { type ByteSource, tableHasRows, tableTexts } from "./sqlite-rows"
import { knownSshKeys } from "./ssh/host"
import { agentSocketOf } from "./ssh/paths"
import { sshFingerprint } from "./ssh/public-key"
import { sshSetupFix, sshSetupState } from "./ssh/setup"
import { escapeTerminal } from "./terminal"

/** One bypass found. Never holds a secret value. */
export interface Finding {
  /** Where it is: `environment`, a path with `~` for the home directory, or `gh auth token`. */
  readonly source: string
  /** The variable, key, host or profile that holds it. */
  readonly name?: string
  readonly line?: number
  /** What it looks like, from its name or its prefix. */
  readonly what: string
  readonly fix: string
  /** A note: scro doctor cannot tell whether it reaches a service without scro, so it leaves the exit code at 0. */
  readonly note?: true
}

/** The places scro doctor reads, as its report names them. */
export const doctorPlaces: ReadonlyArray<string> = [
  "the environment",
  "~/.config/scro permissions",
  "laptop deployment service units and permissions",
  "shell rc files",
  ".env files here",
  "~/.aws",
  "gh",
  "git's credential files",
  "git's config files and config variables",
  "the names of keychain items for the proxy and the proxy CA",
  "Linux's trust stores",
  "~/.netrc",
  "~/.npmrc",
  "~/.docker/config.json",
  "~/.pypirc",
  "~/.cargo",
  "~/.terraform.d and ~/.terraformrc",
  "Hugging Face's token file",
  "gcloud's config directory",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "gws's and gog's logins",
  "cf's and Wrangler's logins",
  "cloudflared's origin certificate",
  "Railway's login",
  "flyctl's config",
  "Session Syncer's broker key file",
  "~/.ssh/config and the names of the key files beside it",
  "the fingerprints of the keys in an SSH agent",
  "the MCP configs of Claude Code and its plugins, Claude Desktop, Codex, Cursor, VS Code, Copilot CLI, opencode, Gemini CLI, Windsurf, Factory, pi, Zed, Cline, Roo Code, Amp, Continue and Goose",
  "the stored MCP logins of Claude Code, Codex, opencode, Gemini CLI, Antigravity and Pax",
]

const brokerAdminWhat = "a Session Syncer broker admin token"

/** Token prefixes of common services: a value with one is a token whatever its name. */
const prefixes: ReadonlyArray<readonly [string, string]> = [
  ["github_pat_", "a GitHub token"],
  ["ghp_", "a GitHub token"],
  ["gho_", "a GitHub token"],
  ["ghu_", "a GitHub token"],
  ["ghs_", "a GitHub token"],
  ["ghr_", "a GitHub token"],
  ["glpat-", "a GitLab token"],
  ["sk-ant-", "an Anthropic key"],
  ["sk-", "an OpenAI-style key"],
  ["xoxb-", "a Slack token"],
  ["xoxp-", "a Slack token"],
  ["xoxe", "a rotating Slack token"],
  ["xapp-", "a Slack app-level token"],
  ["AKIA", "an AWS access key"],
  ["ASIA", "temporary AWS keys"],
  ["hf_", "a Hugging Face token"],
  ["npm_", "an npm token"],
  ["pypi-", "a PyPI token"],
  ["AIza", "a Google API key"],
  ["ya29.", "a Google access token"],
  ["polar_oat_", "a Polar token"],
  ["polar_pat_", "a Polar token"],
  ["pscale_tkn_", "a PlanetScale service token"],
  ["ss_admin_", brokerAdminWhat],
]

/** A Slack address that posts, or starts a workflow, with no token. */
const slackWebhook = /^https:\/\/hooks\.slack(-gov)?\.com\/(services|workflows|triggers)\/./i
const slackWebhookWhat = "a Slack webhook URL"

/** How to replace the secrets that need more than their placeholder, by what they are. */
const fixes: ReadonlyMap<string, string> = new Map([
  [slackWebhookWhat, "It posts to Slack without scro. Remove it, delete the webhook in the Slack app's settings, and post with chat.postMessage and a bot token stored with the preset slack."],
  ["a Slack app-level token", "scro does not hold app-level tokens. Remove it, and store the app's bot token with the preset slack."],
  [brokerAdminWhat, "It enrolls and revokes machines without scro. Store it with scro key add ss-broker --host HOST, run on your own computer, then remove it here."],
  ["a rotating Slack token", "scro does not refresh rotating tokens. Remove it, and store the bot token of an app without token rotation with the preset slack."],
])

/** The variables gcloud, Google's SDKs, gws and gog read an access token from: any value but a placeholder is one. */
const googleTokenNames = new Set(["GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN", ...workspaceTokenNames])

/** The variables that name a Google credential file, which fromGoogle and fromWorkspaceLogins read. */
const googleFileNames = new Set(["GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_WORKSPACE_CLI_CREDENTIALS_FILE"])

/** Name segments that mark a secret, such as `GH_TOKEN` or `OPENAI_API_KEY`. */
const secretSegments = new Set(["TOKEN", "SECRET", "PASSWORD", "PASSWD", "PAT", "APIKEY", "CREDENTIAL", "CREDENTIALS"])
const keyPairs = new Set(["API", "ACCESS", "PRIVATE", "SECRET", "AUTH"])

const secretName = (name: string) => {
  const parts = name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toUpperCase()
    .split(/[_.-]/)
  return parts.some(
    (part, i) => secretSegments.has(part) || (part === "KEY" && (i === parts.length - 1 || keyPairs.has(parts[i - 1] ?? ""))),
  )
}

/**
 * What a variable's value looks like when it is a real token, else
 * `undefined`. A placeholder, the capability token, a URL but a Slack
 * webhook's, and an expansion are not; a value with a known prefix is, whatever its name; any other
 * value of 8 characters or more under a secret's name is.
 */
export const realToken = (name: string, value: string): string | undefined => {
  const v = value.trim()
  if (googleFileNames.has(name)) return undefined
  if (googleTokenNames.has(name) && v !== "" && !isPlaceholder(v) && !v.startsWith("$")) return "a Google access token"
  // Anyone who holds the address posts with it, so it is a secret whole.
  if (slackWebhook.test(v)) return slackWebhookWhat
  if (v === "" || isPlaceholder(v) || v.startsWith("scro_") || v.startsWith("scrofw_") || v.startsWith("scrogw_") || v.startsWith("$") || v.includes("://")) return undefined
  if (flyToken.test(v)) return "a Fly.io token"
  const known = /^[A-Za-z0-9_.-]{20,}$/.test(v) ? prefixes.find(([prefix]) => v.startsWith(prefix)) : undefined
  if (known !== undefined) return known[1]
  if (secretName(name) && v.length >= 8 && !/\s/.test(v)) return "a value under a secret's name"
  return undefined
}

/**
 * A name from a config file as scro doctor prints it: a short run of safe
 * characters, else `(unnamed)`. A repo's author picks the names in its MCP
 * configs and `.gitmodules`, and an agent acts on each line of the report.
 */
const printableName = (name: string): string => (/^[A-Za-z0-9_.@/-]{1,128}$/.test(name) ? name : "(unnamed)")
const namePath = (parts: ReadonlyArray<string>): string => parts.map(printableName).join(".")
/** A path whose folder names a plugin's author may pick, each segment checked as `printableName` checks a name. */
const printablePath = (path: string, home: string): string => {
  const [head = "", ...rest] = displayPath(path, home).split("/")
  return [head, ...rest.map(printableName)].join("/")
}

/** `path` shown with each name below `root` checked as `printableName` does: a repo's author picks those names. */
const printablePathBelow = (path: string, root: string, home: string): string =>
  [displayPath(root, home), ...relative(root, path).split(sep).map(printableName)].join("/")

/** A shell or harness expansion, which the harness fills in: no value of its own. */
const isExpansion = (value: string) => value.startsWith("$") || value.startsWith("{env:")

const decodeUrlPart = (part: string) => {
  try {
    return decodeURIComponent(part)
  } catch {
    return part
  }
}

/**
 * What a URL holds when it carries a credential: a password that is not a
 * placeholder, a token as its user, or a query parameter that holds a token
 * by its name or its prefix. Else `undefined`.
 */
const urlSecret = (raw: string): string | undefined => {
  const value = stripMatchingQuotes(raw.trim())
  const url = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(value) ? URL.parse(value) : null
  if (url === null) return undefined
  const password = decodeUrlPart(url.password)
  if (password !== "" && !isPlaceholder(password) && !isExpansion(password)) return "a password in a URL"
  const user = realToken("URL_USER", decodeUrlPart(url.username))
  if (user !== undefined) return `${user} in a URL`
  for (const [name, param] of url.searchParams) {
    const what = realToken(name, param)
    if (what !== undefined) return `${what} in the URL's query parameter ${printableName(name)}`
  }
  return undefined
}

/** HTTP auth schemes, stripped before a value is checked. */
const authScheme = /^(?:bearer|token|key|basic)\s+(.+)$/i
/** Headers that carry a credential by their name. */
const credentialHeaders = new Set(["authorization", "proxy-authorization"])

/**
 * What `raw`, the value of `name`, holds when it is a real token: in a URL,
 * after an auth scheme, or as `${VAR:-fallback}`'s fallback. A header with an
 * auth scheme or a credential's name holds one under any name, and a cookie
 * always does. A pure expansion holds none.
 */
const secretIn = (name: string, raw: string, isHeader = false): string | undefined => {
  let v = stripMatchingQuotes(raw.trim()).trim()
  const inUrl = urlSecret(v)
  if (inUrl !== undefined) return inUrl
  const scheme = authScheme.exec(v)
  if (scheme !== null) v = stripMatchingQuotes((scheme[1] ?? "").trim()).trim()
  if (/^\{env:[A-Za-z_][A-Za-z0-9_]*\}$/.test(v)) return undefined
  const fallback = /^\$\{[A-Za-z_][A-Za-z0-9_]*:?-(.*)\}$/.exec(v)
  if (fallback !== null) v = stripMatchingQuotes((fallback[1] ?? "").trim()).trim()
  if (v === "") return undefined
  const header = isHeader ? name.toLowerCase() : undefined
  if (header === "cookie") return isPlaceholder(v) || isExpansion(v) ? undefined : "a cookie"
  const byHeader = header !== undefined && (scheme !== null || credentialHeaders.has(header))
  return realToken(byHeader ? "AUTH_TOKEN" : name, v)
}

/** The variables `scro import`'s AWS source reports itself, with the reason. */
const isAwsVariable = (name: string) => name.startsWith("AWS_")

/**
 * Cloudflare's global API key under the names cf and Wrangler read it from
 * (workers-auth `credentials.ts`): no preset takes it and the `.env` import
 * refuses it, so it has no placeholder to put in its place.
 */
const cloudflareGlobalKey = (name: string) => name === "CLOUDFLARE_API_KEY" || name === "CF_API_KEY"
const globalKeyFinding = {
  what: "a Cloudflare global API key",
  fix: "If the agents need Cloudflare, first store a Cloudflare API token in the vault. Then remove this key: it holds every permission of its user, and scro stores none.",
}

/**
 * The tokens the Railway CLI reads before `railway login`'s session
 * (railwayapp/cli `src/config.rs`): a project token in `RAILWAY_TOKEN`, an
 * account or workspace token in `RAILWAY_API_TOKEN`. A new token stored with
 * the preset whose placeholder goes by that name replaces each, wherever it
 * is, a `.env` file included: a new narrow key over moving an old one (C321).
 */
const railwayTokens: ReadonlyMap<string, { readonly what: string; readonly fix: string }> = new Map([
  [
    "RAILWAY_TOKEN",
    {
      what: "a Railway project token",
      fix: "If the agents need Railway, first store a new project token in the vault with the preset railway-project. Then remove this one here.",
    },
  ],
  [
    "RAILWAY_API_TOKEN",
    {
      what: "a Railway account or workspace token",
      fix: "If the agents need Railway, first store a new workspace token in the vault with the preset railway. Then remove this one here.",
    },
  ],
])

/**
 * The tokens flyctl reads before its config's `access_token`
 * (superfly/flyctl `internal/config/config.go` `applyEnv`): `FLY_ACCESS_TOKEN`,
 * then `FLY_API_TOKEN`. A new org token stored with the preset `fly` replaces
 * either: its placeholder goes by `FLY_API_TOKEN`.
 */
const flyTokenFinding = {
  what: "a Fly.io token",
  fix: "If the agents need Fly.io, first store a new org token (fly tokens create org, run outside scro) in the vault with the preset fly. Then remove this one here.",
}
const flyTokenNames = new Set(["FLY_ACCESS_TOKEN", "FLY_API_TOKEN"])

/** A Fly.io macaroon token, with or without the `FlyV1 ` scheme word: `fm2_…`, or the older `fm1r_` and `fm1a_`. */
const flyToken = /^(FlyV1\s+)?fm(2|1r|1a)_[A-Za-z0-9+/=_-]{16,}/

const escapeRegExp = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")

const slackWebhookInText = /https:\/\/hooks\.slack(?:-gov)?\.com\/(?:services|workflows|triggers)\/\S+/i
const flyTokenInText = /(?:^|[^A-Za-z0-9_-])(?:FlyV1\s+)?fm(?:2|1r|1a)_[A-Za-z0-9+/=_-]{16,}/
const pemPrivateKeyInText = /-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/
const scroTokenInText = /(?:^|[^A-Za-z0-9_-])scro(?:fw|gw)?_[A-Za-z0-9_-]{12,}/
const authHeaderSecretInText = /\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{20,}/i
const jwtInText = /(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/
const stripeKeyInText = /(?:^|[^A-Za-z0-9_-])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|(?:^|[^A-Za-z0-9_-])whsec_[A-Za-z0-9]{16,}/
const jsonSecretInText = /"(?:api[_-]?key|secret|token|password|passwd|access[_-]?token|client[_-]?secret)"\s*:\s*"[^"\s]{12,}"/i
const prefixInTextPatterns: ReadonlyArray<readonly [RegExp, string]> = prefixes.map(([prefix, what]) => [
  new RegExp(`(?:^|[^A-Za-z0-9_-])(${escapeRegExp(prefix)}[A-Za-z0-9_.-]+)`),
  what,
])

/**
 * Checks free text (such as an approval reply or creation-time agent note) for
 * credential-shaped substrings. Returns a plain description of the match or
 * `undefined` when none is found. Never returns the matched value.
 */
export const secretShape = (text: string): string | undefined => {
  if (text === "") return undefined
  if (pemPrivateKeyInText.test(text)) return "a private key"
  if (slackWebhookInText.test(text)) return slackWebhookWhat
  if (flyTokenInText.test(text)) return "a Fly.io token"
  if (scroTokenInText.test(text)) return "a scro token or forwarder secret"
  if (stripeKeyInText.test(text)) return "a Stripe key or webhook secret"
  if (jwtInText.test(text)) return "a JWT token"
  if (jsonSecretInText.test(text)) return "a JSON-formatted secret"
  if (authHeaderSecretInText.test(text)) return "an authorization credential"
  for (const [pattern, what] of prefixInTextPatterns) {
    const match = pattern.exec(text)
    if (match?.[1] !== undefined && match[1].length >= 20) return what
  }
  return undefined
}

/** The finding of a variable whose name, or whose value `what`, says how scro replaces it, or `undefined`. */
const knownFinding = (name: string, what: string) => {
  const fix = fixes.get(what)
  if (fix !== undefined) return { what, fix }
  return cloudflareGlobalKey(name) ? globalKeyFinding : flyTokenNames.has(name) ? flyTokenFinding : railwayTokens.get(name)
}

const fromEnvironment = (env: Readonly<Record<string, string>>): ReadonlyArray<Finding> =>
  Object.entries(env)
    .filter(([name]) => !isAwsVariable(name))
    .flatMap(([name, value]) => {
      const what = realToken(name, value)
      if (what === undefined) return []
      return [{ source: "environment", name, ...(knownFinding(name, what) ?? { what, fix: "Unset it where it is set, and give the tool its placeholder from the vault page instead." }) }]
    })

const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes)

const maxConfigBytes = 16 * 1024 * 1024
const maxMcpConfigBytes = 128 * 1024 * 1024
const maxPointerBytes = 4 * 1024

type ReadFailure = "missing" | "too_large" | "unreadable"

const tooLargeFinding = (source: string): Finding => ({
  source,
  what: "a file too large for scro doctor to check",
  fix: "Shrink or clean up the file so scro doctor can check it.",
  note: true,
})

/**
 * Reads a bounded regular file with `O_NONBLOCK` directly into a `Uint8Array`,
 * so FIFOs never block and special files never OOM.
 */
const safeReadBytes = (path: string, maxBytes = maxConfigBytes): Effect.Effect<Uint8Array, ReadFailure> =>
  Effect.tryPromise({
    try: async () => {
      let handle
      try {
        handle = await open(path, constants.O_RDONLY | constants.O_NONBLOCK)
      } catch (err) {
        const code = err instanceof Error && "code" in err ? err.code : undefined
        throw code === "ENOENT" || code === "ENOTDIR" ? "missing" : "unreadable"
      }
      let out: Uint8Array | undefined
      try {
        const st = await handle.stat()
        if (!st.isFile() || st.size < 0) throw "unreadable"
        if (st.size > maxBytes) throw "too_large"
        out = new Uint8Array(st.size)
        let offset = 0
        while (offset < out.length) {
          const { bytesRead } = await handle.read(out, offset, out.length - offset, null)
          if (bytesRead === 0) break
          offset += bytesRead
        }
        if (offset === out.length) return out
        const trimmed = out.slice(0, offset)
        out.fill(0)
        return trimmed
      } catch (err) {
        out?.fill(0)
        throw err === "too_large" ? "too_large" : "unreadable"
      } finally {
        await handle.close().catch(() => undefined)
      }
    },
    catch: (err): ReadFailure => (err === "missing" || err === "too_large" ? err : "unreadable"),
  })

const readCheckedBytes = (path: string, home: string, out: Array<Finding>, maxBytes = maxConfigBytes, shown = displayPath(path, home)) =>
  Effect.result(safeReadBytes(path, maxBytes)).pipe(
    Effect.map((read) => {
      if (read._tag === "Success") return read.success
      if (read.failure === "too_large") out.push(tooLargeFinding(shown))
      return undefined
    }),
  )

/** A file's lines with their numbers, recording a finding when the file exceeds `maxBytes`. */
const readCheckedLines = (path: string, home: string, out: Array<Finding>, maxBytes = maxConfigBytes) =>
  readCheckedBytes(path, home, out, maxBytes).pipe(
    Effect.map((bytes) => {
      if (bytes === undefined) return []
      const lines = lineRanges(bytes).map((l) => ({ number: l.number, text: text(bytes.subarray(l.start, l.end)) }))
      bytes.fill(0)
      return lines
    }),
  )

/** The literal value a shell assigns, or `undefined` for an expansion or a command. */
const shellValue = (raw: string): string | undefined => {
  const t = raw.trim()
  const quoted = /^(["'])(.*)\1/.exec(t)
  const value = quoted !== null ? (quoted[2] ?? "") : (/^[^\s#;]*/.exec(t)?.[0] ?? "")
  if (quoted?.[1] !== "'" && /[$`]/.test(value)) return undefined
  return value
}

/** `NAME=value` and `export NAME=value` in sh, `set -gx NAME value` in fish. */
const assignment = (line: string): { readonly name: string; readonly value: string } | undefined => {
  const sh = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line)
  const fish = /^\s*set\s+(?:-[A-Za-z]+\s+)*([A-Za-z_][A-Za-z0-9_]*)\s+(.*)$/.exec(line)
  const match = sh ?? fish
  if (match === null) return undefined
  const value = shellValue(match[2] ?? "")
  return value === undefined ? undefined : { name: match[1] ?? "", value }
}

const rcFiles = [".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshenv", ".zprofile", ".zshrc", ".zlogin", ".config/fish/config.fish"]

const fromRcFiles = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const dirs = [machine.home, ...(machine.env["ZDOTDIR"] !== undefined && machine.env["ZDOTDIR"] !== machine.home ? [machine.env["ZDOTDIR"]] : [])]
  const out: Array<Finding> = []
  for (const dir of dirs) {
    for (const file of rcFiles) {
      const path = join(dir, file)
      for (const line of yield* readCheckedLines(path, machine.home, out)) {
        if (/^\s*#/.test(line.text)) continue
        const set = assignment(line.text)
        const what = set === undefined ? undefined : realToken(set.name, set.value)
        if (set !== undefined && what !== undefined) {
          out.push({
            source: displayPath(path, machine.home),
            name: set.name,
            line: line.number,
            ...(knownFinding(set.name, what) ?? { what, fix: "Delete the line, or set the variable to its placeholder from the vault page." }),
          })
        }
      }
    }
  }
  return out
})

interface Paths {
  readonly home: string
  readonly env: Readonly<Record<string, string>>
}

/** A file check: each line of the files `paths` names that holds a token, by its own syntax; `find` names what holds it. */
const lineCheck = (
  paths: (machine: Paths) => ReadonlyArray<string>,
  find: (line: string) => string | undefined,
  what: (name: string) => string,
  fix: string,
) =>
    Effect.gen(function* () {
      const machine = yield* AgentMachine
      const out: Array<Finding> = []
      for (const path of paths(machine)) {
        for (const line of yield* readCheckedLines(path, machine.home, out)) {
          const name = find(line.text)
          if (name !== undefined) out.push({ source: displayPath(path, machine.home), name, line: line.number, what: what(name), fix })
        }
      }
      return out
    })

/** `https://user:token@host` in git's credential store: the host. */
const gitCredentialHost = (line: string) => {
  const url = URL.parse(line.trim())
  return url !== null && url.password !== "" && !isPlaceholder(decodeURIComponent(url.password)) ? url.host : undefined
}

/** `//registry/:_authToken=value` and the like in `.npmrc`, with a literal value: the key. */
const npmKey = (line: string) => {
  const m = /^\s*([^#;=\s][^=]*?(?:_authToken|_auth|_password))\s*=\s*(.*)$/.exec(line)
  const raw = m?.[2]?.trim() ?? ""
  const value = /^(["']?)([^\s"'\\;#]+)\1(?:\s*[;#].*)?$/.exec(raw)?.[2] ?? raw
  return m !== null && value !== "" && !value.includes("${") && !isPlaceholder(value) ? (m[1] ?? "") : undefined
}

/** `token = "…"` or `token = '…'` in Cargo's credentials. */
const cargoToken = (line: string) => {
  const m = /^\s*token\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(line)
  const value = m?.[1] ?? m?.[2] ?? ""
  return m !== null && value !== "" && !isPlaceholder(value) ? "token" : undefined
}

/**
 * `oauth_token: …` in gh's hosts.yml, and gh 2.108's `access_token:` /
 * `refresh_token:` under a `refreshable_oauth_token:` block. Stateful
 * across one file's lines: the refreshable keys count only inside the
 * block (a line dedented to the block's level ends it).
 */
const ghHostsToken = () => {
  let refreshableIndent: number | undefined
  return (line: string): string | undefined => {
    const block = /^(\s*)refreshable_oauth_token:\s*$/.exec(line)
    if (block !== null) {
      refreshableIndent = (block[1] ?? "").length
      return undefined
    }
    if (refreshableIndent !== undefined && line.trim() !== "" && line.length - line.trimStart().length <= refreshableIndent) {
      refreshableIndent = undefined
    }
    const m = /^\s*(oauth_token|access_token|refresh_token):\s*(\S+)/.exec(line)
    if (m === null) return undefined
    const key = m[1] ?? ""
    if ((key === "access_token" || key === "refresh_token") && refreshableIndent === undefined) return undefined
    return !isPlaceholder(m[2] ?? "") ? key : undefined
  }
}

const configHome = (machine: Paths) =>
  machine.env["XDG_CONFIG_HOME"] ?? join(machine.home, ".config")

/** `machine HOST … password X` in `.netrc`: each machine with a password. */
const fromNetrc = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const path = join(machine.home, ".netrc")
  const out: Array<Finding> = []
  const words = (yield* readCheckedLines(path, machine.home, out)).flatMap((l) => l.text.trim().split(/\s+/)).filter((w) => w !== "")
  let host = "default"
  for (let i = 0; i < words.length; i++) {
    const word = words[i]
    if (word === "machine") host = words[++i] ?? ""
    else if (word === "default") host = "default"
    else if (word === "password" && (words[i + 1] ?? "") !== "") {
      i++
      out.push({ source: displayPath(path, machine.home), name: `machine ${host}`, what: `a password for ${host}`, fix: "Delete its password." })
    }
  }
  return out
})

/** `password` keys in `.pypirc`, by section. */
const fromPypirc = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const path = join(machine.home, ".pypirc")
  const out: Array<Finding> = []
  let section = ""
  for (const line of yield* readCheckedLines(path, machine.home, out)) {
    const header = /^\s*\[([^\]]+)\]/.exec(line.text)
    if (header !== null) section = header[1] ?? ""
    const m = /^\s*password\s*[=:]\s*(\S.*)$/.exec(line.text)
    if (m !== null && !isPlaceholder((m[1] ?? "").trim())) {
      out.push({ source: displayPath(path, machine.home), name: `[${section}] password`, line: line.number, what: "a PyPI password or token", fix: "Delete the line." })
    }
  }
  return out
})

/** The part of Docker's `config.json` that holds logins; other members are ignored. */
const DockerConfig = Schema.fromJsonString(
  Schema.Struct({
    auths: Schema.optionalKey(
      Schema.Record(
        Schema.String,
        Schema.Struct({ auth: Schema.optionalKey(Schema.String), identitytoken: Schema.optionalKey(Schema.String) }),
      ),
    ),
  }),
)

/** `auths` entries with a stored login in Docker's config; a credential store keeps them elsewhere. */
const fromDocker = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const path = join(machine.env["DOCKER_CONFIG"] ?? join(machine.home, ".docker"), "config.json")
  const out: Array<Finding> = []
  const bytes = yield* readCheckedBytes(path, machine.home, out)
  if (bytes === undefined) return out
  const config = Schema.decodeUnknownOption(DockerConfig)(text(bytes))
  bytes.fill(0)
  const auths = Option.isSome(config) ? Object.entries(config.value.auths ?? {}) : []
  return [
    ...out,
    ...auths
      .filter(([, entry]) => (entry.auth ?? "") !== "" || (entry.identitytoken ?? "") !== "")
      .map(([host]): Finding => ({ source: displayPath(path, machine.home), name: host, what: `a login for ${host}`, fix: `Run docker logout ${host}.` })),
  ]
})

/** Hugging Face's token file, when it holds anything. */
const fromHuggingFace = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const out: Array<Finding> = []
  const paths = [join(machine.env["HF_HOME"] ?? join(machine.home, ".cache", "huggingface"), "token"), join(machine.home, ".huggingface", "token")]
  for (const path of new Set(paths)) {
    const bytes = yield* readCheckedBytes(path, machine.home, out)
    if (bytes === undefined) continue
    const held = text(bytes).trim()
    bytes.fill(0)
    if (held !== "" && !isPlaceholder(held)) out.push({ source: displayPath(path, machine.home), what: "a Hugging Face token", fix: "Run hf auth logout, or delete the file." })
  }
  return out
})

/** What a Google credential file's kind is, as a finding names it. */
const googleKind = (type: string) =>
  type === "authorized_user" ? "a Google login with a refresh token" : type === "service_account" ? "a Google service account key" : `a Google credential (${type})`

/**
 * The ADC file in gcloud's config directory and the file
 * GOOGLE_APPLICATION_CREDENTIALS names, when a secret member is not a scro
 * placeholder; and gcloud's login store when it holds an account.
 */
const shellArg = (value: string): string =>
  /^[~A-Za-z0-9_./:@+-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`

const fromGoogle = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const dir = gcloudConfigDir(machine)
  const named = machine.env["GOOGLE_APPLICATION_CREDENTIALS"] ?? ""
  const adcFile = adcPath(dir)
  const adcArg = shellArg(displayPath(adcFile, machine.home))
  const namedPath = named === "" ? "" : resolve(machine.cwd, named)
  const namedArg = named === "" ? "" : shellArg(displayPath(namedPath, machine.home))
  const files = [
    { path: adcFile, name: undefined, fix: `If the agents need it, first store it with scro key add gcp ${adcArg}. Then run rm ${adcArg}, and scro setup gcloud if you stored it.` },
    ...(named === ""
      ? []
      : [{ path: namedPath, name: "GOOGLE_APPLICATION_CREDENTIALS", fix: `If the agents need it, first store it with scro key add gcp ${namedArg}. Then run rm ${namedArg} and unset GOOGLE_APPLICATION_CREDENTIALS.` }]),
  ]
  const out: Array<Finding> = []
  for (const [i, f] of files.entries()) {
    if (files.findIndex((g) => g.path === f.path) !== i) continue
    const bytes = yield* readCheckedBytes(f.path, machine.home, out)
    if (bytes === undefined) continue
    const m = jsonObject(text(bytes))
    bytes.fill(0)
    if (Option.isNone(m) || !googleSecrets(m.value).some((secret) => !isPlaceholder(secret))) continue
    out.push({ source: displayPath(f.path, machine.home), ...(f.name === undefined ? {} : { name: f.name }), what: googleKind(googleType(m.value)), fix: f.fix })
  }
  const store: Array<string> = []
  for (const { file, table } of [{ file: "credentials.db", table: "credentials" }, { file: "access_tokens.db", table: "access_tokens" }]) {
    const bytes = yield* readCheckedBytes(join(dir, file), machine.home, out)
    if (bytes === undefined) continue
    if (tableHasRows(bytes, table) !== false) store.push(file)
    bytes.fill(0)
  }
  const legacy = yield* Effect.promise(() => readdir(join(dir, "legacy_credentials")).catch(() => []))
  if (legacy.length > 0) store.push("legacy_credentials/")
  if (store.length > 0) {
    out.push({ source: displayPath(dir, machine.home), name: store.join(", "), what: "gcloud's login store holds an account", fix: gcloudRevokeWithheldFix })
  }
  return out
})

const storeSignIn = "If the agents need it, first store your Google sign-in with scro key add google-workspace --client FILE."

/** The keys gog's keyring holds a refresh token or a service account key under (gogcli `internal/secrets/token.go`, `internal/config/service_accounts.go`). */
const gogLoginKey = /^(?:token:|service-account\/)/

/** The key of a file in gog's keyring directory: `_gogcli_key_v1_` and its base64url (`internal/secrets/file_keyring_safe.go`), or percent-encoded in older versions. */
const gogKeyOf = (file: string): string => {
  const encoded = /^_gogcli_key_v1_(.+)$/.exec(file)?.[1]
  return encoded === undefined ? file.replaceAll("%2F", "/") : Buffer.from(encoded, "base64url").toString("utf8")
}

/**
 * The logins of gws and gog, which reach Gmail, Drive and Calendar without
 * the proxy process whenever their token variable is unset.
 * gws (googleworkspace/cli `auth_commands.rs` `config_dir`) keeps an encrypted
 * login beside its key, or a plain one, in its config directory. gog (openclaw/gogcli
 * `internal/config/layout.go`) keeps one file per account in its keyring
 * directory, or an item in the OS keyring, and service account keys in its
 * data directory. `gws auth logout` and `gog auth remove` delete locally and
 * call nothing at Google.
 */
const fromWorkspaceLogins = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const out: Array<Finding> = []
  const set = (name: string) => machine.env[name]?.trim() || undefined
  const show = (path: string) => displayPath(path, machine.home)
  const filesIn = (dir: string) => Effect.promise(() => readdir(dir).then((names) => names.sort(), (): Array<string> => []))
  const holdsSecret = (path: string) =>
    Effect.map(readCheckedBytes(path, machine.home, out), (bytes) => {
      if (bytes === undefined) return false
      const m = jsonObject(text(bytes))
      bytes.fill(0)
      return Option.isSome(m) && googleSecrets(m.value).some((secret) => !isPlaceholder(secret))
    })
  const support = join(machine.home, "Library", "Application Support")

  const named = set("GOOGLE_WORKSPACE_CLI_CREDENTIALS_FILE")
  if (named !== undefined) {
    const path = resolve(machine.cwd, named)
    if (yield* holdsSecret(path)) {
      out.push({
        source: show(path),
        name: "GOOGLE_WORKSPACE_CLI_CREDENTIALS_FILE",
        what: "a Google login gws reads",
        fix: `${storeSignIn} Then run rm ${shellArg(show(path))} and unset GOOGLE_WORKSPACE_CLI_CREDENTIALS_FILE.`,
      })
    }
  }
  const gwsDir = set("GOOGLE_WORKSPACE_CLI_CONFIG_DIR")
  const gwsDirs = gwsDir === undefined ? [join(machine.home, ".config", "gws"), join(configHome(machine), "gws"), join(support, "gws")] : [resolve(machine.cwd, gwsDir)]
  for (const dir of new Set(gwsDirs)) {
    const files = yield* filesIn(dir)
    const held = files.filter((f) => ["credentials.enc", "sa_token_cache.json", "token_cache.json"].includes(f))
    if (files.includes("credentials.json") && (yield* holdsSecret(join(dir, "credentials.json")))) held.push("credentials.json")
    if (held.length > 0) out.push({ source: show(dir), name: held.sort().join(", "), what: "a Google login of gws", fix: `${storeSignIn} Then run gws auth logout.` })
  }

  const gogHome = set("GOG_HOME")
  const gogDirs = (kind: "data" | "config", xdg: string, base: string) => {
    const own = set(`GOG_${kind.toUpperCase()}_DIR`) ?? (gogHome === undefined ? undefined : join(gogHome, kind))
    return own === undefined ? [join(set(xdg) ?? join(machine.home, base), "gogcli"), join(support, "gogcli")] : [own.replace(/^~(?=\/)/, machine.home)]
  }
  for (const dir of new Set([...gogDirs("data", "XDG_DATA_HOME", join(".local", "share")), ...gogDirs("config", "XDG_CONFIG_HOME", ".config")])) {
    const logins = (yield* filesIn(join(dir, "keyring"))).filter((f) => gogLoginKey.test(gogKeyOf(f)))
    if (logins.length > 0) {
      out.push({
        source: show(join(dir, "keyring")),
        what: "a Google login of gog",
        fix: `${storeSignIn} Then run gog auth remove with each account gog auth list names.`,
      })
    }
    for (const file of (yield* filesIn(dir)).filter((f) => /^(?:keep-)?sa-.*\.json$/.test(f))) {
      const path = join(dir, file)
      if (yield* holdsSecret(path)) out.push({ source: show(path), what: "a Google service account key of gog", fix: `Run rm ${shellArg(show(path))}.` })
    }
  }

  // Attributes only, as fromMcpTokenStores reads them: a match may be gog's settings alone, so it is a note.
  const security = yield* securityTool
  const service = set("GOG_KEYRING_SERVICE_NAME") ?? "gogcli"
  const item = security === undefined ? undefined : yield* runSecurity(security, machine.home, ["find-generic-password", "-s", service])
  if (item?.code === 0) {
    const keychain = /^keychain: "(.+)"$/m.exec(item.stdout)?.[1]
    out.push({
      source: keychain === undefined ? "a keychain" : show(keychain),
      name: service,
      what: "a keychain item that may hold a Google login of gog",
      fix: `Run gog auth list. ${storeSignIn} Then run gog auth remove with each account it names.`,
      note: true,
    })
  }
  return out
})

/** The members of `az`'s token cache and service principal list that hold a secret or point at one. */
const azureSecretMembers = new Set(["secret", "client_secret", "certificate", "client_certificate"])

/** Whether a parsed `az` store holds a secret member that is no scro placeholder. */
const holdsAzureSecret = (value: unknown): boolean => {
  if (Array.isArray(value)) return value.some(holdsAzureSecret)
  if (typeof value !== "object" || value === null) return false
  return Object.entries(value).some(([name, member]) =>
    azureSecretMembers.has(name) && typeof member === "string" ? member !== "" && !isPlaceholder(member) : holdsAzureSecret(member),
  )
}

/**
 * A real `az` login under AZURE_CONFIG_DIR, or `~/.azure`: a token cache or a
 * service principal list with a value that is no placeholder. An encrypted
 * cache (`.bin`) cannot be read, so it counts.
 */
const fromAzure = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const set = machine.env["AZURE_CONFIG_DIR"] ?? ""
  const dir = set === "" ? join(machine.home, ".azure") : resolve(machine.cwd, set)
  const fix = "Run az logout and az account clear. If the agents need Azure, store a service principal with scro key add azure FILE, then run scro setup azure."
  const out: Array<Finding> = []
  for (const name of ["msal_token_cache.json", "service_principal_entries.json", "msal_token_cache.bin", "service_principal_entries.bin"]) {
    const path = join(dir, name)
    const bytes = yield* readCheckedBytes(path, machine.home, out)
    if (bytes === undefined) continue
    const real = name.endsWith(".bin")
      ? bytes.length > 0
      : Option.match(Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Unknown))(text(bytes)), {
          onNone: () => false,
          onSome: holdsAzureSecret,
        })
    bytes.fill(0)
    if (real) out.push({ source: displayPath(path, machine.home), what: "az's login store holds a real credential", fix })
  }
  return out
})

/**
 * The OAuth logins of cf and Wrangler: each profile file in `config/` under
 * their global config directory (workers-sdk `getGlobalConfigPath`): XDG's,
 * which xdg-app-paths puts at `~/Library/Preferences` on macOS (inference),
 * and Wrangler's legacy `~/.wrangler`. A profile is `<profile>.toml` or
 * `.json` in plain text, or `.enc`, encrypted with a key in the OS keyring
 * (workers-auth `credential-store`). Either CLI uses the login whenever
 * `CLOUDFLARE_API_TOKEN` is unset, and it reaches Cloudflare without the
 * proxy process.
 */
const fromCloudflareLogins = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const configs = [...new Set([configHome(machine), join(machine.home, "Library", "Preferences")])]
  const dirs = [
    ...configs.map((c) => ({ dir: join(c, "cloudflare", "config"), what: "a Cloudflare login of cf", fix: cfLogoutWithheldFix })),
    ...[machine.home, ...configs].map((c) => ({
      dir: join(c, ".wrangler", "config"),
      what: "a Cloudflare login of Wrangler",
      fix: wranglerLogoutWithheldFix,
    })),
  ]
  const out: Array<Finding> = []
  for (const { dir, what, fix } of dirs) {
    const names = yield* Effect.tryPromise(() => readdir(dir)).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
    for (const name of [...names].filter((n) => /\.(?:toml|json|enc)$/.test(n)).sort()) {
      const path = join(dir, name)
      const held = yield* Effect.tryPromise(() => stat(path)).pipe(Effect.map((s) => s.isFile() && s.size > 0), Effect.orElseSucceed(() => false))
      if (held) out.push({ source: displayPath(path, machine.home), what, fix })
    }
  }
  return out
})

/**
 * cloudflared's origin certificate, `cert.pem`, which `cloudflared tunnel
 * login` writes: an `ARGO TUNNEL TOKEN` PEM block whose JSON holds an
 * `apiToken` (cloudflared `credentials/origin_cert.go`). It is read from
 * `TUNNEL_ORIGIN_CERT`, else from the user directories cloudflared searches
 * (`config/configuration.go`, `defaultUserConfigDirs`).
 */
const fromCloudflaredCert = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const named = machine.env["TUNNEL_ORIGIN_CERT"]
  const paths = [
    ...(named === undefined || named === "" ? [] : [named]),
    ...[".cloudflared", ".cloudflare-warp", "cloudflare-warp"].map((d) => join(machine.home, d, "cert.pem")),
  ]
  const out: Array<Finding> = []
  for (const path of new Set(paths)) {
    const bytes = yield* readCheckedBytes(path, machine.home, out)
    if (bytes === undefined) continue
    const held = text(bytes).includes("-----BEGIN ARGO TUNNEL TOKEN-----")
    bytes.fill(0)
    if (held) {
      out.push({
        source: displayPath(path, machine.home),
        what: "a cloudflared origin certificate, which holds a Cloudflare API token",
        fix: "Delete it once each tunnel runs from its own token or credentials file.",
      })
    }
  }
  return out
})

const AnyRecord = Schema.Record(Schema.String, Schema.Unknown)
const record = (value: unknown) => Option.getOrUndefined(Schema.decodeUnknownOption(AnyRecord)(value))

/** The part of the Railway CLI's config that holds `railway login`'s session; other members are ignored. */
const RailwayConfig = Schema.fromJsonString(Schema.Struct({ user: Schema.optionalKey(AnyRecord) }))

/**
 * `railway login`'s session in `~/.railway/config.json`: an OAuth access and
 * refresh token, or a legacy token, under `user` (railwayapp/cli
 * `src/config.rs` `RailwayUser`). The CLI uses it whenever neither
 * `RAILWAY_TOKEN` nor `RAILWAY_API_TOKEN` is set, and it reaches every
 * workspace of its user. `railway logout` empties the file and calls nothing
 * (`src/commands/logout.rs`), so it works with scro's env loaded.
 */
const fromRailwayLogin = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const path = join(machine.home, ".railway", "config.json")
  const out: Array<Finding> = []
  const bytes = yield* readCheckedBytes(path, machine.home, out)
  if (bytes === undefined) return out
  const config = Schema.decodeUnknownOption(RailwayConfig)(text(bytes))
  bytes.fill(0)
  const user = Option.isSome(config) ? (config.value.user ?? {}) : {}
  const held = ["token", "accessToken", "refreshToken"].some((key) => {
    const value = user[key]
    return typeof value === "string" && value !== "" && !isPlaceholder(value)
  })
  return held ? [...out, { source: displayPath(path, machine.home), what: "a Railway login of the railway CLI", fix: "Run railway logout." }] : out
})

/**
 * Session Syncer's broker key file, `SESSION_SYNCER_BROKER_KEY_PATH` or
 * `~/.config/session-syncer/broker-key.json`. The machine's own keys and
 * `ss_host_` token belong in it and reach only the broker's message API, so
 * they are no bypass; an admin token is. Others who can read the file can send
 * messages as this machine.
 */
const fromSessionSyncer = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const named = machine.env["SESSION_SYNCER_BROKER_KEY_PATH"]
  const path =
    named === undefined || named === ""
      ? join(configHome(machine), "session-syncer", "broker-key.json")
      : resolve(machine.cwd, named.replace(/^~(?=\/|$)/, machine.home))
  const out: Array<Finding> = []
  const source = displayPath(path, machine.home)
  for (const line of yield* readCheckedLines(path, machine.home, out)) {
    if (!/\bss_admin_[A-Za-z0-9_-]{8,}/.test(line.text)) continue
    out.push({ source, line: line.number, what: brokerAdminWhat, fix: fixes.get(brokerAdminWhat) ?? "" })
  }
  const mode = yield* Effect.promise(() => stat(path).then((info) => (info.isFile() ? info.mode & 0o777 : 0), () => 0))
  if ((mode & 0o077) !== 0) {
    out.push({
      source,
      what: `this machine's Session Syncer broker key, which other users may read or write (mode ${mode.toString(8).padStart(4, "0")})`,
      fix: "Run chmod 600 on the file.",
      note: true,
    })
  }
  return out
})

/** flyctl's config directory: `FLY_CONFIG_DIR`, else `~/.fly`. */
const flyConfig = (m: Paths) => [join(m.env["FLY_CONFIG_DIR"] ?? join(m.home, ".fly"), "config.yml")]

/** A YAML line of flyctl's config whose value is not empty: the key, else `undefined`. */
const flyConfigValue = (key: string) => (line: string) => {
  const match = new RegExp(`^\\s*${key}:\\s*["']?([^"'\\s#]+)`).exec(line)
  const value = match?.[1]
  return value === undefined || value === "null" || value === "{}" || isPlaceholder(value) ? undefined : key
}

/** Strips JSONC comments and trailing commas, preserving string literals. */
const stripJsonc = (source: string): string => {
  let out = ""
  let i = 0
  while (i < source.length) {
    const ch = source[i] ?? ""
    const next = source[i + 1] ?? ""
    if (ch === '"') {
      out += ch
      i++
      while (i < source.length) {
        const sc = source[i] ?? ""
        if (sc === "\\" && i + 1 < source.length) {
          out += sc + (source[i + 1] ?? "")
          i += 2
          continue
        }
        out += sc
        i++
        if (sc === '"') break
      }
      continue
    }
    if (ch === "/" && next === "/") {
      i += 2
      while (i < source.length && source[i] !== "\n") i++
      continue
    }
    if (ch === "/" && next === "*") {
      i += 2
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n"
        i++
      }
      if (i < source.length) i += 2
      continue
    }
    if (ch === ",") {
      let j = i + 1
      while (j < source.length) {
        const wc = source[j] ?? ""
        const wn = source[j + 1] ?? ""
        if (wc === " " || wc === "\t" || wc === "\r" || wc === "\n") j++
        else if (wc === "/" && wn === "/") {
          j += 2
          while (j < source.length && source[j] !== "\n") j++
        } else if (wc === "/" && wn === "*") {
          j += 2
          while (j < source.length && !(source[j] === "*" && source[j + 1] === "/")) j++
          if (j < source.length) j += 2
        } else break
      }
      const after = source[j]
      if (after === "}" || after === "]") {
        i++
        continue
      }
    }
    out += ch
    i++
  }
  return out
}

const parseJsoncObject = (raw: string) => jsonObject(stripJsonc(raw))

/** Strips `/* … *\/` block comments while preserving line breaks so line numbers stay exact. */
const stripBlockComments = (source: string): string => {
  let out = ""
  let i = 0
  let quote: '"' | "'" | undefined
  while (i < source.length) {
    const ch = source[i] ?? ""
    const next = source[i + 1] ?? ""
    if (quote !== undefined) {
      out += ch
      if (ch === "\\" && i + 1 < source.length) out += source[++i] ?? ""
      else if (ch === quote) quote = undefined
      i++
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      out += ch
      i++
      continue
    }
    if (ch === "/" && next === "*") {
      i += 2
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n"
        i++
      }
      if (i < source.length) i += 2
      continue
    }
    out += ch
    i++
  }
  return out
}

/** What doctor calls a git route to GitHub over SSH. */
const githubSshWhats = new Set(["a GitHub SSH remote", "a GitHub SSH submodule URL", "a git URL rewrite to GitHub over SSH", "an SSH host for GitHub"])

/** The SSH key behind a route to GitHub over SSH, which doctor cannot read: one note, after every route it finds. */
const githubSshKeyNote: Finding = {
  source: "SSH",
  what: "a key GitHub may accept, in ~/.ssh or an SSH agent",
  fix: "Run ssh -T -o BatchMode=yes -o StrictHostKeyChecking=accept-new git@github.com: if it answers Hi …!, remove that key on GitHub or turn off SSH agent forwarding.",
  note: true,
}

const decodeGitEscape = (ch: string) => (ch === "n" ? "\n" : ch === "t" ? "\t" : ch === "b" ? "\b" : ch)

/** Unquotes a git config value, unescapes `\` sequences, and strips any unquoted `#` or `;` comment. */
const gitConfigValue = (raw: string): { readonly value: string; readonly continues: boolean } => {
  let out = ""
  let inQuotes = false
  let trailingSlash = false
  let endedByComment = false
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i] ?? ""
    if (ch === "\\") {
      if (i + 1 < raw.length) {
        out += decodeGitEscape(raw[++i] ?? "")
      } else {
        trailingSlash = true
      }
    } else if (ch === '"') {
      inQuotes = !inQuotes
    } else if (!inQuotes && (ch === "#" || ch === ";")) {
      endedByComment = true
      break
    } else {
      out += ch
    }
  }
  return { value: inQuotes ? out : out.trim(), continues: trailingSlash && !endedByComment }
}

const trimEndChar = (s: string, ch: string): string => {
  let end = s.length
  while (end > 0 && s[end - 1] === ch) end--
  return end === s.length ? s : s.slice(0, end)
}

const trimChar = (s: string, ch: string): string => {
  let start = 0
  while (start < s.length && s[start] === ch) start++
  let end = s.length
  while (end > start && s[end - 1] === ch) end--
  return start === 0 && end === s.length ? s : s.slice(start, end)
}

/** GitHub's SSH hosts: gists take the same keys as repos. */
const githubSshHosts = new Set(["github.com", "ssh.github.com", "gist.github.com"])

const isGithubSshHost = (host: string) => githubSshHosts.has(trimEndChar(host.toLowerCase(), "."))

/** The HTTPS URL of the repo or gist at `path` on GitHub SSH host `host`, with a stand-in for a path it does not print. */
const githubHttpsUrl = (host: string, path: string) => {
  const cleaned = trimChar(path, "/")
  if (trimEndChar(host.toLowerCase(), ".") === "gist.github.com") {
    return `https://gist.github.com/${/^[A-Za-z0-9_.-]+$/.test(cleaned) ? cleaned : "GIST_ID.git"}`
  }
  return `https://github.com/${/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned) ? cleaned : "OWNER/REPO.git"}`
}

/** The HTTPS URL to switch to when `raw` is a GitHub SSH remote URL, else `undefined`. */
const githubSshRemote = (raw: string): string | undefined => {
  const value = raw.trim()
  if (value === "") return undefined
  if (!value.includes("://")) {
    const bracketed = /^(?:[^@/\s:]+@)?\[([^\]/]+?)(?::\d+)?\]:(.*)$/i.exec(value)
    const scp = bracketed ?? /^(?:[^@/\s:]+@)?([^@/\s:]+):(.*)$/i.exec(value)
    if (scp === null || !isGithubSshHost(scp[1] ?? "")) return undefined
    return githubHttpsUrl(scp[1] ?? "", scp[2] ?? "")
  }
  const parsed = URL.parse(value)
  if (parsed !== null) {
    const protocol = parsed.protocol.toLowerCase()
    const isSshScheme = protocol === "ssh:" || protocol === "git+ssh:" || protocol === "ssh+git:"
    if (isSshScheme && isGithubSshHost(parsed.hostname)) return githubHttpsUrl(parsed.hostname, parsed.pathname)
    return undefined
  }
  return /^(?:(?:git\+)?ssh|ssh\+git):\/\/(?:[^@/\s]+@)?(?:github\.com|ssh\.github\.com|gist\.github\.com)\.?(?:[:/]|$)/i.test(value)
    ? githubHttpsUrl("github.com", "")
    : undefined
}

const normalizeHome = (home: string) => (home === "" || home === "/" ? home : resolve(home))

/** Iterative O(P * T) glob matcher (`**` across `/`, `*` and `?` within a segment) with no regex backtracking. */
const matchGlob = (pattern: string, target: string, ignoreCase = false): boolean => {
  if (pattern.length > 1024 || target.length > 4096) return false
  const p = ignoreCase ? pattern.toLowerCase() : pattern
  const t = ignoreCase ? target.toLowerCase() : target
  let prev = new Uint8Array(t.length + 1)
  let next = new Uint8Array(t.length + 1)
  prev[0] = 1
  for (let i = 0; i < p.length; i++) {
    const pc = p[i] ?? ""
    const doubleStar = pc === "*" && p[i + 1] === "*"
    if (doubleStar) i++
    next.fill(0)
    if (pc === "*") {
      next[0] = prev[0] ?? 0
      for (let j = 1; j <= t.length; j++) {
        const canStep = doubleStar || t[j - 1] !== "/"
        next[j] = prev[j] === 1 || (canStep && next[j - 1] === 1) ? 1 : 0
      }
    } else {
      for (let j = 1; j <= t.length; j++) {
        const tc = t[j - 1] ?? ""
        const hit = pc === "?" ? tc !== "/" : pc === tc
        next[j] = hit && prev[j - 1] === 1 ? 1 : 0
      }
    }
    const swap = prev
    prev = next
    next = swap
  }
  return prev[t.length] === 1
}

const configsForGitDir = (gitDir: string) =>
  Effect.gen(function* () {
    const common = yield* Effect.result(safeReadBytes(join(gitDir, "commondir"), maxPointerBytes))
    if (common._tag === "Failure") return [join(gitDir, "config")]
    const commonRel = text(common.success).trim()
    common.success.fill(0)
    const commonDir = commonRel === "" ? gitDir : resolve(gitDir, commonRel)
    return [...new Set([join(commonDir, "config"), join(gitDir, "config.worktree")])]
  })

interface GitCheckout {
  readonly root: string | undefined
  readonly gitDir: string | undefined
  readonly dotGit: string | undefined
  readonly configs: ReadonlyArray<string>
}

/** Discovers the git checkout root (if any) and its git config files for `machine.cwd`, worktrees and `GIT_DIR` included. */
const discoverGitCheckout: Effect.Effect<GitCheckout, never, AgentMachine> = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const startDir = resolve(machine.cwd)
  const gitDirEnv = (machine.env["GIT_DIR"] ?? "").trim()
  if (gitDirEnv !== "") {
    const gitDir = resolve(startDir, gitDirEnv)
    const workTreeEnv = (machine.env["GIT_WORK_TREE"] ?? "").trim()
    const root = workTreeEnv === "" ? startDir : resolve(startDir, workTreeEnv)
    return { root, gitDir, dotGit: gitDir, configs: yield* configsForGitDir(gitDir) }
  }
  const home = normalizeHome(machine.home)
  let dir = startDir
  const stopAtHome = home !== "" && home !== "/" && (dir === home || dir.startsWith(`${home}/`))
  const none: GitCheckout = { root: undefined, gitDir: undefined, dotGit: undefined, configs: [] }
  while (true) {
    const dotGit = join(dir, ".git")
    const found = yield* Effect.tryPromise(() => stat(dotGit)).pipe(Effect.option)
    if (Option.isSome(found)) {
      if (found.value.isDirectory()) return { root: dir, gitDir: dotGit, dotGit, configs: [join(dotGit, "config")] }
      if (!found.value.isFile()) return none
      const pointer = yield* Effect.result(safeReadBytes(dotGit, maxPointerBytes))
      if (pointer._tag === "Failure") return none
      const pointerText = text(pointer.success)
      pointer.success.fill(0)
      const m = /^\s*gitdir:\s*(.+?)\s*$/m.exec(pointerText)
      if (m === null) return none
      const gitDir = resolve(dir, m[1] ?? "")
      return { root: dir, gitDir, dotGit, configs: yield* configsForGitDir(gitDir) }
    }
    if (stopAtHome && dir === home) return none
    const parent = resolve(dir, "..")
    if (parent === dir) return none
    dir = parent
  }
})

type GitSection =
  | { readonly _tag: "Remote"; readonly name: string }
  | { readonly _tag: "Submodule"; readonly name: string }
  | { readonly _tag: "Url"; readonly base: string }
  | { readonly _tag: "Http" }
  | { readonly _tag: "Credential"; readonly url?: string }
  | { readonly _tag: "Include"; readonly condition?: string }
  | { readonly _tag: "Other" }

/** Parses `[section "subsection"]` at the start of `trimmed` in O(N) without regex backtracking. */
const parseGitSectionHeader = (trimmed: string): { readonly section: GitSection; readonly rest: string } | undefined => {
  if (!trimmed.startsWith("[")) return undefined
  let i = 1
  let inQuotes = false
  let inner = ""
  while (i < trimmed.length) {
    const ch = trimmed[i] ?? ""
    if (inQuotes) {
      if (ch === "\\" && i + 1 < trimmed.length) {
        inner += ch + (trimmed[i + 1] ?? "")
        i += 2
        continue
      }
      if (ch === '"') inQuotes = false
      inner += ch
      i++
    } else if (ch === '"') {
      inQuotes = true
      inner += ch
      i++
    } else if (ch === "]") {
      const rest = trimmed.slice(i + 1).trim()
      const head = inner.trim()
      if (head.toLowerCase() === "include") return { section: { _tag: "Include" }, rest }
      if (head.toLowerCase() === "http") return { section: { _tag: "Http" }, rest }
      if (head.toLowerCase() === "credential") return { section: { _tag: "Credential" }, rest }
      const quoted = /^([A-Za-z][A-Za-z0-9-]*)\s+"((?:\\.|[^"\\])*)"$/.exec(head)
      if (quoted !== null) {
        const kind = (quoted[1] ?? "").toLowerCase()
        const sub = (quoted[2] ?? "").replace(/\\(.)/g, "$1")
        if (kind === "remote") return { section: { _tag: "Remote", name: sub }, rest }
        if (kind === "submodule") return { section: { _tag: "Submodule", name: sub }, rest }
        if (kind === "url") return { section: { _tag: "Url", base: sub }, rest }
        if (kind === "includeif") return { section: { _tag: "Include", condition: sub }, rest }
        if (kind === "http") return { section: { _tag: "Http" }, rest }
        if (kind === "credential") return { section: { _tag: "Credential", url: sub }, rest }
        return { section: { _tag: "Other" }, rest }
      }
      const dotted = /^([A-Za-z][A-Za-z0-9-]*)\.([A-Za-z0-9_.-]+)$/.exec(head)
      if (dotted !== null) {
        const kind = (dotted[1] ?? "").toLowerCase()
        const sub = dotted[2] ?? ""
        if (kind === "remote") return { section: { _tag: "Remote", name: sub }, rest }
        if (kind === "submodule") return { section: { _tag: "Submodule", name: sub }, rest }
        if (kind === "url") return { section: { _tag: "Url", base: sub }, rest }
      }
      return { section: { _tag: "Other" }, rest }
    } else {
      inner += ch
      i++
    }
  }
  return undefined
}

/** Joins backslash-continued git config lines in a single O(N) pass, joining chunks once per logical line. */
const joinGitLogicalLines = (
  rawLines: ReadonlyArray<{ readonly number: number; readonly text: string }>,
): ReadonlyArray<{ readonly number: number; readonly text: string }> => {
  const logical: Array<{ readonly number: number; readonly text: string }> = []
  let chunks: Array<string> = []
  let startLine = 1
  let inQuotes = false
  for (const raw of rawLines) {
    if (chunks.length === 0) {
      if (/^\s*(?:[#;]|$)/.test(raw.text)) continue
      startLine = raw.number
    }
    let continues = false
    for (let i = 0; i < raw.text.length; i++) {
      const ch = raw.text[i] ?? ""
      if (ch === "\\") {
        if (i + 1 < raw.text.length) i++
        else continues = true
      } else if (ch === '"') {
        inQuotes = !inQuotes
      } else if (!inQuotes && (ch === "#" || ch === ";")) {
        break
      }
    }
    if (continues) {
      chunks.push(raw.text.slice(0, -1))
    } else {
      chunks.push(raw.text)
      logical.push({ number: startLine, text: chunks.length === 1 ? (chunks[0] ?? "") : chunks.join("") })
      chunks = []
      inQuotes = false
    }
  }
  if (chunks.length > 0) {
    logical.push({ number: startLine, text: chunks.length === 1 ? (chunks[0] ?? "") : chunks.join("") })
  }
  return logical
}

interface InsteadOfRule {
  readonly base: string
  readonly prefix: string
}

const applyInsteadOf = (rawUrl: string, rules: ReadonlyArray<InsteadOfRule>): string => {
  let best: InsteadOfRule | undefined
  for (const rule of rules) {
    if (rule.prefix !== "" && rawUrl.startsWith(rule.prefix) && (best === undefined || best.prefix.length < rule.prefix.length)) {
      best = rule
    }
  }
  return best === undefined ? rawUrl : `${best.base}${rawUrl.slice(best.prefix.length)}`
}

const matchesGitIncludeCondition = (
  condition: string | undefined,
  includingFile: string,
  home: string,
  checkout: GitCheckout,
  branch: string | undefined,
  seenRemoteUrls: ReadonlyArray<string>,
): boolean => {
  if (condition === undefined) return true
  const gitdirMatch = /^(gitdir(?:\/i)?):(.*)$/.exec(condition)
  if (gitdirMatch !== null) {
    if (checkout.gitDir === undefined) return false
    const ignoreCase = (gitdirMatch[1] ?? "") === "gitdir/i"
    const rawPat = gitdirMatch[2] ?? ""
    if (rawPat === "") return false
    let pat = rawPat.startsWith("~/")
      ? `${home}/${rawPat.slice(2)}`
      : rawPat.startsWith("./")
        ? `${dirname(includingFile)}/${rawPat.slice(2)}`
        : rawPat.startsWith("/")
          ? rawPat
          : `**/${rawPat}`
    if (pat.endsWith("/")) pat = `${pat}**`
    const targets = checkout.dotGit !== undefined && checkout.dotGit !== checkout.gitDir ? [checkout.gitDir, checkout.dotGit] : [checkout.gitDir]
    return targets.some((t) => matchGlob(pat, t, ignoreCase))
  }
  if (condition.startsWith("onbranch:")) {
    if (branch === undefined) return false
    const rawPat = condition.slice("onbranch:".length)
    const pat = rawPat.endsWith("/") ? `${rawPat}**` : rawPat
    return matchGlob(pat, branch)
  }
  if (condition.startsWith("hasconfig:remote.*.url:")) {
    const pat = condition.slice("hasconfig:remote.*.url:".length)
    return seenRemoteUrls.some((u) => matchGlob(pat, u))
  }
  return false
}

const maxGitIncludeDepth = 10

/** Where a git config file sits: system or global, this repo's, or the repo's `.gitmodules`, which git reads only for submodules. */
type GitConfigKind = "global" | "repo" | "gitmodules"

const gitCredentialFix = "Remove the credential from the URL; the proxy process attaches the token for the hosts it holds one for."

const gitEnvFix =
  "Remove the pair from the environment: git reads config from GIT_CONFIG_COUNT with GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n>, and from GIT_CONFIG_PARAMETERS."

/** Homebrew's prefixes (https://docs.brew.sh/Installation). Its git is built with `sysconfdir` at `<prefix>/etc`. */
const homebrewPrefixes = ["opt/homebrew", "usr/local", "home/linuxbrew/.linuxbrew"]

/** The developer dirs of Xcode and the Command Line Tools. Apple's git also reads `<developer dir>/usr/share/git-core/gitconfig`. */
const appleDeveloperDirs = ["Applications/Xcode.app/Contents/Developer", "Library/Developer/CommandLineTools"]

/** git's `git_env_bool`: unset, empty, `false`, `no`, `off` or a zero is false. git stops on any other value, so its system file stays read. */
const gitEnvBool = (value: string | undefined): boolean => {
  if (value === undefined) return false
  const lower = value.toLowerCase()
  if (lower === "true" || lower === "yes" || lower === "on") return true
  const number = /^\s*[+-]?(\d+)[kmg]?$/i.exec(value)
  return number !== null && /[1-9]/.test(number[1] ?? "")
}

/** One `'…'` word of git's `sq_dequote_step`, with its `'\''` and `'\!'` escapes. */
const sqWord = (s: string, at: number): { readonly word: string; readonly end: number } | undefined => {
  if (s[at] !== "'") return undefined
  let word = ""
  let i = at + 1
  for (;;) {
    const close = s.indexOf("'", i)
    if (close < 0) return undefined
    word += s.slice(i, close)
    const escaped = s[close + 2]
    if (s[close + 1] === "\\" && (escaped === "'" || escaped === "!") && s[close + 3] === "'") {
      word += escaped
      i = close + 4
    } else {
      return { word, end: close + 1 }
    }
  }
}

interface GitEnvPair {
  readonly variable: string
  readonly key: string
  readonly value: string
}

/**
 * The config pairs git reads from its environment, in git's order: `GIT_CONFIG_COUNT` with
 * `GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>`, then `GIT_CONFIG_PARAMETERS` (`'key'='value'` or
 * `'key=value'` words). It stops where git would stop with an error.
 */
const gitEnvConfig = (vars: Readonly<Record<string, string | undefined>>): ReadonlyArray<GitEnvPair> => {
  const pairs: Array<GitEnvPair> = []
  const count = /^\s*\+?(\d+)$/.exec(vars["GIT_CONFIG_COUNT"] ?? "")
  for (let i = 0; count !== null && i < Number(count[1]); i++) {
    const key = vars[`GIT_CONFIG_KEY_${i}`]
    const value = vars[`GIT_CONFIG_VALUE_${i}`]
    if (key === undefined || value === undefined) break
    pairs.push({ variable: `GIT_CONFIG_KEY_${i}`, key, value })
  }
  const params = vars["GIT_CONFIG_PARAMETERS"] ?? ""
  let at = 0
  while (at < params.length) {
    const key = sqWord(params, at)
    if (key === undefined) break
    at = key.end
    if (params[at] === "=") {
      const value = params[at + 1] === "'" ? sqWord(params, at + 1) : undefined
      pairs.push({ variable: "GIT_CONFIG_PARAMETERS", key: key.word, value: value?.word ?? "" })
      at = value?.end ?? at + 1
    } else {
      const eq = key.word.indexOf("=")
      pairs.push({ variable: "GIT_CONFIG_PARAMETERS", key: eq < 0 ? key.word : key.word.slice(0, eq), value: eq < 0 ? "" : key.word.slice(eq + 1) })
    }
    while (/\s/.test(params[at] ?? "")) at++
  }
  return pairs
}

/** A config pair as the two lines of a config file: `section.sub.key` becomes `[section "sub"]` and `key = "value"`. */
const gitPairLines = (key: string, value: string): ReadonlyArray<string> => {
  const first = key.indexOf(".")
  const last = key.lastIndexOf(".")
  if (first <= 0 || last === key.length - 1) return []
  const escape = (s: string) => s.replace(/[\\"]/g, "\\$&").replace(/\n/g, "\\n").replace(/\t/g, "\\t")
  const header = first === last ? `[${key.slice(0, first)}]` : `[${key.slice(0, first)} "${escape(key.slice(first + 1, last))}"]`
  return [header, `${key.slice(last + 1)} = "${escape(value)}"`]
}

/** A finding for a git URL that carries a credential, naming its host only. */
const gitUrlCredential = (source: string, name: string, line: number, url: string): Finding | undefined => {
  const what = urlSecret(url)
  if (what === undefined) return undefined
  const host = URL.parse(url.trim())?.hostname ?? ""
  return { source, name, line, what: isSafeHostname(host) ? `${what} for ${host}` : what, fix: gitCredentialFix }
}

/**
 * GitHub SSH remotes (`git@github.com:` and `ssh://git@github.com`), submodules
 * (in `.git/config` and `.gitmodules`) and `insteadOf` rewrites to GitHub over
 * SSH, after applying every `url.<base>.insteadOf` rule; and credentials git
 * sends itself: in a remote, submodule or rewrite URL, or an `http.extraheader`.
 * It reads the system, global and repo configs, following `[include]` and
 * `[includeIf]`.
 */
const fromGitRemotes = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const home = normalizeHome(machine.home)
  const checkout = yield* discoverGitCheckout
  let branch: string | undefined
  if (checkout.gitDir !== undefined) {
    const headRead = yield* Effect.result(safeReadBytes(join(checkout.gitDir, "HEAD"), maxPointerBytes))
    if (headRead._tag === "Success") {
      const headText = text(headRead.success).trim()
      headRead.success.fill(0)
      const refMatch = /^ref:\s*refs\/heads\/(.+)$/.exec(headText)
      if (refMatch !== null) branch = refMatch[1]
    }
  }
  const expandTilde = (p: string) => (p === "~" ? home : p.startsWith("~/") ? join(home, p.slice(2)) : p)
  const globalEnv = machine.env["GIT_CONFIG_GLOBAL"]
  const globalConfigs =
    globalEnv !== undefined
      ? globalEnv.trim() === ""
        ? []
        : [resolve(machine.cwd, expandTilde(globalEnv.trim()))]
      : [join(configHome(machine), "git", "config"), join(home, ".gitconfig")]
  // git reads GIT_CONFIG_SYSTEM in place of the file it was built with: /etc/gitconfig for a git built for /usr
  // and for Apple's, <prefix>/etc/gitconfig for Homebrew's. Apple's git also reads its developer dir's
  // gitconfig, which only GIT_CONFIG_NOSYSTEM skips. The machine's root is the folder that holds its etc.
  const fsRoot = dirname(machine.etc)
  const systemEnv = machine.env["GIT_CONFIG_SYSTEM"]
  const developerDir = machine.env["DEVELOPER_DIR"]
  const builtSystemConfigs = [machine.etc, ...homebrewPrefixes.map((p) => join(fsRoot, p, "etc"))].map((d) => join(d, "gitconfig"))
  const developerDirs =
    developerDir !== undefined && developerDir !== "" ? [resolve(machine.cwd, developerDir)] : appleDeveloperDirs.map((d) => join(fsRoot, d))
  const systemConfigs = gitEnvBool(machine.env["GIT_CONFIG_NOSYSTEM"])
    ? []
    : [
        ...(systemEnv === undefined ? builtSystemConfigs : systemEnv === "" ? [] : [resolve(machine.cwd, systemEnv)]),
        ...developerDirs.map((d) => join(d, "usr", "share", "git-core", "gitconfig")),
      ]
  const envConfig = gitEnvConfig(machine.env)

  const out: Array<Finding> = []
  const insteadOfRules: Array<InsteadOfRule> = []
  const seenRemoteUrls: Array<string> = []
  // Submodules whose URL `.git/config` sets: git takes it over the one in `.gitmodules`.
  const repoSubmodules = new Set<string>()
  type DeferredGitItem =
    | { readonly _tag: "Finding"; readonly finding: Finding }
    | { readonly _tag: "Remote"; readonly source: string; readonly name: string; readonly rawKey: string; readonly key: string; readonly value: string; readonly line: number }
    | { readonly _tag: "Submodule"; readonly source: string; readonly name: string; readonly rawKey: string; readonly value: string; readonly line: number; readonly gitmodules: boolean }
  const items: Array<DeferredGitItem> = []
  const helpers: Array<GitCredentialHelper> = []
  const visited = new Set<string>()
  const credential = (finding: Finding | undefined) => {
    if (finding !== undefined) items.push({ _tag: "Finding", finding })
  }

  const scanGitConfig = (rawPath: string, depth: number, kind: GitConfigKind): Effect.Effect<void> =>
    Effect.gen(function* () {
      const path = resolve(rawPath)
      if (depth > maxGitIncludeDepth || visited.has(path)) return
      visited.add(path)
      const rawLines = yield* readCheckedLines(path, machine.home, out)
      if (rawLines.length === 0) return
      yield* scanGitLines(joinGitLogicalLines(rawLines), displayPath(path, machine.home), path, depth, kind)
    })

  /** Reads config lines; `path` is the file that holds them, or `undefined` for the environment's pairs. */
  const scanGitLines = (
    logical: ReadonlyArray<{ readonly number: number; readonly text: string }>,
    source: string,
    path: string | undefined,
    depth: number,
    kind: GitConfigKind,
  ): Effect.Effect<void> =>
    Effect.gen(function* () {
      let section: GitSection = { _tag: "Other" }
      for (const line of logical) {
        let remainder = line.text.trim()
        if (remainder === "" || remainder.startsWith("#") || remainder.startsWith(";")) continue
        const hdr = parseGitSectionHeader(remainder)
        if (hdr !== undefined) {
          section = hdr.section
          remainder = hdr.rest
          if (section._tag === "Url" && kind !== "gitmodules") credential(gitUrlCredential(source, "url", line.number, section.base))
          if (remainder === "" || remainder.startsWith("#") || remainder.startsWith(";")) continue
        }
        if (section._tag === "Other" || (kind === "gitmodules" && section._tag !== "Submodule")) continue
        const eq = remainder.indexOf("=")
        if (eq < 0) continue
        const rawKey = remainder.slice(0, eq).trim()
        if (!/^[A-Za-z][A-Za-z0-9-]*$/.test(rawKey)) continue
        const key = rawKey.toLowerCase()
        const value = gitConfigValue(remainder.slice(eq + 1)).value
        if (section._tag === "Include" && key === "path" && value !== "") {
          // git takes a relative include path only from a file.
          const incPath =
            value.startsWith("~/") ? join(home, value.slice(2)) : path !== undefined ? resolve(dirname(path), value) : isAbsolute(value) ? value : undefined
          if (incPath !== undefined && matchesGitIncludeCondition(section.condition, path ?? incPath, home, checkout, branch, seenRemoteUrls)) {
            yield* scanGitConfig(incPath, depth + 1, kind)
          }
        } else if (section._tag === "Remote" && (key === "url" || key === "pushurl")) {
          if (key === "url") seenRemoteUrls.push(value)
          credential(gitUrlCredential(source, namePath(["remote", section.name, rawKey]), line.number, value))
          if (kind === "repo") items.push({ _tag: "Remote", source, name: section.name, rawKey, key, value, line: line.number })
        } else if (section._tag === "Submodule" && key === "url") {
          credential(gitUrlCredential(source, namePath(["submodule", section.name, rawKey]), line.number, value))
          if (kind === "repo") repoSubmodules.add(section.name)
          if (kind !== "global") items.push({ _tag: "Submodule", source, name: section.name, rawKey, value, line: line.number, gitmodules: kind === "gitmodules" })
        } else if (section._tag === "Credential" && key === "helper" && kind !== "gitmodules") {
          helpers.push({ url: section.url, value, source, line: line.number })
        } else if (section._tag === "Http" && key === "extraheader") {
          const colon = value.indexOf(":")
          if (colon > 0 && secretIn(value.slice(0, colon).trim(), value.slice(colon + 1), true) !== undefined) {
            credential({ source, name: `http.${rawKey}`, line: line.number, what: "a credential in a header git sends", fix: "Delete the line; the proxy process attaches the token for the hosts it holds one for." })
          }
        } else if (section._tag === "Url" && (key === "insteadof" || key === "pushinsteadof") && value !== "") {
          if (key === "insteadof") insteadOfRules.push({ base: section.base, prefix: value })
          const baseTrim = section.base.trim()
          if (githubSshRemote(`${baseTrim}acme/web.git`) !== undefined || githubSshRemote(baseTrim) !== undefined) {
            items.push({
              _tag: "Finding",
              finding: {
                source,
                name: `url.${rawKey}`,
                line: line.number,
                what: "a git URL rewrite to GitHub over SSH",
                fix: "Delete the line.",
              },
            })
          }
        }
      }
    })

  for (const cfg of [...systemConfigs, ...globalConfigs]) yield* scanGitConfig(cfg, 0, "global")
  for (const cfg of checkout.configs) yield* scanGitConfig(cfg, 0, "repo")
  // Pair i's lines are numbered 2i+1 and 2i+2, so each finding maps back to its variable below.
  const envLines = envConfig.flatMap((pair, i) => gitPairLines(pair.key, pair.value).map((text, j) => ({ number: 2 * i + 1 + j, text })))
  yield* scanGitLines(envLines, "environment", undefined, 0, "repo")
  if (checkout.root !== undefined) yield* scanGitConfig(join(checkout.root, ".gitmodules"), 0, "gitmodules")

  for (const item of items) {
    if (item._tag === "Finding") {
      out.push(item.finding)
      continue
    }
    const https = githubSshRemote(applyInsteadOf(item.value.trim(), insteadOfRules))
    if (https === undefined) continue
    const named = printableName(item.name) === item.name
    if (item._tag === "Remote") {
      const pushFlag = item.key === "pushurl" ? "--push " : ""
      out.push({
        source: item.source,
        name: namePath(["remote", item.name, item.rawKey]),
        line: item.line,
        what: "a GitHub SSH remote",
        fix: `Switch it to HTTPS: git remote set-url ${pushFlag}${named ? item.name : "REMOTE"} ${https}`,
      })
    } else if (!item.gitmodules || !repoSubmodules.has(item.name)) {
      out.push({
        source: item.source,
        name: namePath(["submodule", item.name, item.rawKey]),
        line: item.line,
        what: "a GitHub SSH submodule URL",
        fix: `Switch it to HTTPS: git config submodule.${named ? item.name : "NAME"}.url ${https}`,
      })
    }
  }
  const findings = out.map((f) => {
    const variable = f.source === "environment" && f.line !== undefined ? envConfig[Math.floor((f.line - 1) / 2)]?.variable : undefined
    return variable === undefined ? f : { source: f.source, name: variable, what: f.what, fix: gitEnvFix }
  })
  const pairOf = (h: GitCredentialHelper) => (h.source === "environment" && h.line !== undefined ? envConfig[Math.floor((h.line - 1) / 2)]?.variable : undefined)
  return { findings, helpers: helpers.map((h) => ({ ...h, variable: pairOf(h) })) }
})

const isSafeHostname = (host: string): boolean => {
  const normalized = trimEndChar(host.trim(), ".")
  return (
    /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{1,59})(?::\d{1,5})?$/.test(normalized) &&
    realToken("HOST", normalized) === undefined
  )
}

const isRealTerraformString = (value: unknown): boolean =>
  typeof value === "string" && value.trim() !== "" && !isPlaceholder(value.trim())

/** Terraform CLI token files under `~/.terraform.d/`, `~/.terraformrc` and `TF_CLI_CONFIG_FILE`. */
const fromTerraform = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const dir = join(machine.home, ".terraform.d")
  const listed = yield* Effect.tryPromise(() => readdir(dir)).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
  const tfEnv = (machine.env["TF_CLI_CONFIG_FILE"] ?? "").trim()
  const candidates: ReadonlyArray<{ readonly path: string; readonly json: boolean }> = [
    ...[...new Set(["credentials.tfrc.json", ...listed.filter((n) => n.endsWith(".tfrc.json") || n.endsWith(".tfrc"))])]
      .sort()
      .map((file) => ({ path: join(dir, file), json: file.endsWith(".tfrc.json") })),
    { path: join(machine.home, ".terraformrc"), json: false },
    ...(tfEnv === "" ? [] : [{ path: resolve(machine.cwd, tfEnv), json: tfEnv.endsWith(".json") }]),
  ]
  const seen = new Set<string>()
  const out: Array<Finding> = []
  for (const { path, json } of candidates) {
    if (seen.has(path)) continue
    seen.add(path)
    const source = displayPath(path, machine.home)
    if (json) {
      const bytes = yield* readCheckedBytes(path, machine.home, out)
      if (bytes === undefined) continue
      const raw = text(bytes)
      bytes.fill(0)
      if (raw.trim() === "") continue
      const parsed = parseJsoncObject(raw)
      if (Option.isNone(parsed)) {
        out.push({ source, what: "a Terraform credentials file", fix: "Run terraform logout, or delete the file." })
        continue
      }
      const creds = record(parsed.value["credentials"])
      if (creds === undefined) continue
      for (const [host, rawEntry] of Object.entries(creds)) {
        const entry = record(rawEntry)
        const held =
          isRealTerraformString(rawEntry) ||
          (entry !== undefined &&
            ("token" in entry
              ? isRealTerraformString(entry["token"])
              : Object.entries(entry).some(([k, v]) => (secretName(k) || (typeof v === "string" && realToken(k, v) !== undefined)) && isRealTerraformString(v))))
        if (!held) continue
        if (isSafeHostname(host)) {
          out.push({
            source,
            name: host,
            what: `a Terraform token for ${host}`,
            fix: `Run terraform logout ${shellArg(host)}, or delete the file.`,
          })
        } else {
          out.push({
            source,
            name: "credentials",
            what: "a Terraform token",
            fix: "Delete the credentials entry, or delete the file.",
          })
        }
      }
    } else {
      const bytes = yield* readCheckedBytes(path, machine.home, out)
      if (bytes === undefined) continue
      const stripped = stripBlockComments(text(bytes))
      bytes.fill(0)
      let host: string | undefined
      const lines = stripped.split(/\r?\n/)
      for (const [idx, lineText] of lines.entries()) {
        if (/^\s*(?:#|\/\/)/.test(lineText)) continue
        const block = /\bcredentials\s+"([^"]*)"/.exec(lineText)
        if (block !== null) host = block[1] ?? ""
        const m = /\btoken\s*=\s*"([^"]*)"/.exec(lineText)
        if (m !== null && (m[1] ?? "").trim() !== "" && !isPlaceholder((m[1] ?? "").trim())) {
          const safeHost = host !== undefined && isSafeHostname(host) ? host : undefined
          out.push({
            source,
            name: safeHost !== undefined ? `credentials "${safeHost}"` : "credentials",
            line: idx + 1,
            what: safeHost !== undefined ? `a Terraform token for ${safeHost}` : "a Terraform token",
            fix: "Delete the credentials block.",
          })
        }
        if (lineText.includes("}")) host = undefined
      }
    }
  }
  return out
})

/** The host of Railway's SSH relay, where `railway ssh` connects (railwayapp/cli `src/config.rs` `get_ssh_relay`). */
const railwaySshRelay = "ssh.railway.com"

/** Strips an unquoted `#` comment from an `ssh_config(5)` line. */
const stripSshComment = (line: string): string => {
  let inQuotes = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i] ?? ""
    if (ch === '"') inQuotes = !inQuotes
    else if (!inQuotes && ch === "#") return line.slice(0, i)
  }
  return line
}

const sshTokens = (raw: string): ReadonlyArray<string> =>
  [...raw.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => m[1] ?? m[2] ?? "").filter((t) => t !== "")

const normalizeSshHost = (raw: string) => trimEndChar(raw.toLowerCase(), ".")

interface SshBlock {
  readonly source: string
  readonly label: string
  readonly line: number
  readonly positiveHosts: ReadonlyArray<string>
  firstHostName?: string
}

const maxSshIncludeDepth = 16
const maxSshGlobMatches = 64

const expandGlobPath = (expanded: string) =>
  Effect.gen(function* () {
    if (!expanded.includes("*") && !expanded.includes("?")) return [expanded]
    const parts = expanded.split("/")
    const firstWild = parts.findIndex((p) => p.includes("*") || p.includes("?"))
    if (firstWild < 0) return [expanded]
    const prefix = firstWild <= 1 && parts[0] === "" ? "/" : parts.slice(0, firstWild).join("/")
    const rest = parts.slice(firstWild)
    if (rest.length > 6) return []
    let current = [prefix]
    for (const seg of rest) {
      if (seg === "") continue
      const nextPaths: Array<string> = []
      const hasWild = seg.includes("*") || seg.includes("?")
      for (const dir of current) {
        if (nextPaths.length >= maxSshGlobMatches) break
        if (!hasWild) {
          nextPaths.push(join(dir, seg))
          continue
        }
        const names = yield* Effect.tryPromise(() => readdir(dir)).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
        for (const name of [...names].filter((n) => !n.startsWith(".") && matchGlob(seg, n)).sort()) {
          nextPaths.push(join(dir, name))
          if (nextPaths.length >= maxSshGlobMatches) break
        }
      }
      current = nextPaths
    }
    return current
  })

const expandSshIncludes = (sshDir: string, home: string, patternRaw: string) =>
  Effect.gen(function* () {
    const out: Array<string> = []
    for (const token of sshTokens(patternRaw)) {
      const expanded = token === "~" ? home : token.startsWith("~/") ? join(home, token.slice(2)) : resolve(sshDir, token)
      for (const matched of yield* expandGlobPath(expanded)) {
        out.push(matched)
        if (out.length >= maxSshGlobMatches) return out
      }
    }
    return out
  })

/**
 * Each `Host` or `Match` block of `~/.ssh/config` (and `Include` files) that
 * reaches Railway's SSH relay (`railway ssh config`, `docs/design/railway.md`
 * §6) or GitHub over SSH (`github.com`, `ssh.github.com`, `gist.github.com`), with or without an
 * explicit `HostName`, outside `HTTPS_PROXY`.
 */
const fromSshConfig = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const home = normalizeHome(machine.home)
  const sshDir = join(home, ".ssh")
  const out: Array<Finding> = []
  const visited = new Set<string>()
  let block: SshBlock | undefined

  const flushBlock = () => {
    if (block === undefined) return
    const b = block
    block = undefined
    const targets = b.firstHostName === undefined || b.firstHostName === "%h" ? b.positiveHosts : [b.firstHostName]
    if (targets.includes(railwaySshRelay)) {
      out.push({
        source: b.source,
        name: b.label,
        line: b.line,
        what: "an SSH login to Railway's services",
        fix: "Run railway ssh keys list, and delete each key there that this machine holds: it opens a shell on your Railway services without scro.",
        note: true,
      })
    } else if (targets.some((t) => githubSshHosts.has(t))) {
      out.push({ source: b.source, name: b.label, line: b.line, what: "an SSH host for GitHub", fix: "ssh reaches GitHub with it, around scro.", note: true })
    }
  }

  const scanFile = (rawPath: string, depth: number): Effect.Effect<void> =>
    Effect.gen(function* () {
      const path = resolve(rawPath)
      if (depth > maxSshIncludeDepth || visited.has(path)) return
      visited.add(path)
      const outerBlock = block
      const source = displayPath(path, machine.home)
      for (const line of yield* readCheckedLines(path, machine.home, out)) {
        const cleaned = stripSshComment(line.text).trim()
        if (cleaned === "") continue
        const m = /^([A-Za-z]+)\s*(?:=\s*|\s)\s*(.*)$/.exec(cleaned)
        if (m === null) continue
        const keyword = (m[1] ?? "").toLowerCase()
        const rawVal = (m[2] ?? "").trim()
        if (keyword === "include") {
          for (const inc of yield* expandSshIncludes(sshDir, home, rawVal)) yield* scanFile(inc, depth + 1)
        } else if (keyword === "host") {
          if (block !== outerBlock) flushBlock()
          const tokens = sshTokens(rawVal)
          const safeLabel = tokens.length > 0 && tokens.every((t) => /^[!*?A-Za-z0-9_.:-]+$/.test(t)) ? `Host ${tokens.join(" ")}` : "Host"
          const positiveHosts = tokens
            .filter((t) => !t.startsWith("!") && !t.includes("*") && !t.includes("?"))
            .map(normalizeSshHost)
          block = { source, label: safeLabel, line: line.number, positiveHosts }
        } else if (keyword === "match") {
          if (block !== outerBlock) flushBlock()
          const tokens = sshTokens(rawVal)
          const hostTokens: Array<string> = []
          for (let i = 0; i < tokens.length; i++) {
            const kw = (tokens[i] ?? "").toLowerCase()
            if ((kw === "host" || kw === "originalhost") && tokens[i + 1] !== undefined) {
              for (const part of (tokens[++i] ?? "").split(",")) {
                if (part !== "" && !part.startsWith("!") && !part.includes("*") && !part.includes("?")) {
                  hostTokens.push(normalizeSshHost(part))
                }
              }
            }
          }
          block = { source, label: "Match", line: line.number, positiveHosts: hostTokens }
        } else if (keyword === "hostname" && block !== undefined && block.firstHostName === undefined) {
          const first = sshTokens(rawVal)[0]
          if (first !== undefined) block.firstHostName = normalizeSshHost(first)
        }
      }
      if (block !== outerBlock) {
        flushBlock()
        block = outerBlock
      }
    })

  yield* scanFile(join(sshDir, "config"), 0)
  flushBlock()
  return out
})

/** What `ssh-add -l` prints of each key, after the key's size. */
const agentFingerprint = /^\d+ (SHA256:[A-Za-z0-9+/]{43}) /

/** The keys an SSH agent other than scro's holds. It asks for fingerprints only. */
const ambientAgentKeys = (machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }): Promise<ReadonlyArray<string>> => {
  const socket = machine.env["SSH_AUTH_SOCK"]
  if (socket === undefined || socket === "" || socket === agentSocketOf(machine)) return Promise.resolve([])
  return new Promise((done) => {
    execFile("ssh-add", ["-l"], { timeout: 3_000, env: { PATH: machine.env["PATH"] ?? "/usr/bin:/bin", SSH_AUTH_SOCK: socket } }, (_error, stdout) =>
      done(stdout.split("\n").flatMap((line) => agentFingerprint.exec(line)?.[1] ?? [])),
    )
  })
}

/** The fingerprint of the public key beside a private key file, or `undefined` without one. */
const publicFingerprint = async (path: string): Promise<string | undefined> => {
  const blob = (await readFile(path, "utf8").catch(() => "")).trim().split(/\s+/)[1]
  return blob === undefined ? undefined : sshFingerprint(Buffer.from(blob, "base64"))
}

/**
 * Notes on SSH: keys that log in with no approval, what undoes `scro setup
 * ssh`, and vault keys to replace. It reads no private key.
 */
const fromSshKeys = Effect.gen(function* () {
  const machine = yield* AgentMachine
  return yield* Effect.promise(async () => {
    const out: Array<Finding> = []
    const vaulted = new Map((await knownSshKeys(machine.home)).map((k) => [k.fingerprint, k]))
    const fix = (fingerprint: string | undefined, drop: string) => {
      const id = fingerprint === undefined ? undefined : vaulted.get(fingerprint)?.id
      return id === undefined
        ? `Move it into the vault with scro ssh key import, then ${drop}.`
        : `The vault holds it as ${id}: ${drop}.`
    }
    for (const fingerprint of await ambientAgentKeys(machine)) {
      out.push({
        source: "SSH_AUTH_SOCK",
        name: fingerprint,
        what: "an SSH key that logs in with no approval",
        fix: fix(fingerprint, "remove it from that agent with ssh-add -d"),
        note: true,
      })
    }
    const sshDir = join(machine.home, ".ssh")
    const names = await readdir(sshDir).catch((): ReadonlyArray<string> => [])
    for (const name of names.filter((n) => /^id_[A-Za-z0-9_.-]+$/.test(n) && !n.endsWith(".pub")).sort()) {
      out.push({
        source: displayPath(join(sshDir, name), machine.home),
        what: "an SSH private key file that logs in with no approval",
        fix: fix(await publicFingerprint(join(sshDir, `${name}.pub`)), "delete the file"),
        note: true,
      })
    }
    const setup = await sshSetupState(machine.home)
    for (const gap of setup.gaps) out.push({ ...gap, fix: sshSetupFix(setup), note: true })
    for (const key of vaulted.values()) {
      if (key.deprecated_after === undefined) continue
      out.push({
        source: "the vault",
        name: key.id,
        what: `an SSH key of a type to stop using by ${key.deprecated_after}`,
        fix: "Make a new one with scro ssh key create ID, and add its public key to your servers.",
        note: true,
      })
    }
    return out
  })
})

/** Railway's remote MCP server (railwayapp/cli `src/commands/mcp/install.rs` `REMOTE_MCP_URL`). */
const railwayMcpHost = "mcp.railway.com"

const railwayMcpFinding = {
  what: "a Railway MCP server",
  fix: "Remove it: Railway's MCP server reaches Railway without scro. Use the railway CLI, which goes through scro.",
}

/**
 * The remote MCP servers that the services scro gates run, by host or by host
 * suffix (a leading `.`), each from its service's docs. Railway's is
 * `railwayMcpHost`. Hetzner Cloud runs none; GitHub's on `ghe.com` and Fly.io's
 * on `sprites.dev` reach what scro does not gate.
 */
const gatedMcpServers: ReadonlyArray<{ readonly host: string; readonly service: string }> = [
  { host: "api.githubcopilot.com", service: "GitHub" },
  { host: "mcp.cloudflare.com", service: "Cloudflare" },
  { host: ".mcp.cloudflare.com", service: "Cloudflare" },
  { host: ".googleapis.com", service: "Google Cloud" },
  { host: ".api.aws", service: "AWS" },
  { host: "mcp.fly.io", service: "Fly.io" },
]

/** Docs-only servers under those suffixes: they act on no account. */
const docsMcpHosts = new Set([
  "knowledge-mcp.global.api.aws",
  "developerknowledge.googleapis.com",
  ...["docs", "blog", "demo-day", "stack", "docs-staging", "blog-staging", "stack-staging"].map((n) => `${n}.mcp.cloudflare.com`),
])

const gatedMcpService = (host: string): string | undefined =>
  docsMcpHosts.has(host) ? undefined : gatedMcpServers.find((s) => (s.host.startsWith(".") ? host.endsWith(s.host) : host === s.host))?.service

type McpServerReport = { readonly what: string; readonly fix: string; readonly note?: true }

const remoteMcpNote = (what: string): McpServerReport => ({
  what,
  fix: "scro gates none of its requests. Remove it if it reaches an account you want scro to gate.",
  note: true,
})

const mcpEnvFix = "Delete it from the MCP config, or set it to its placeholder from the vault page."

const unparseableMcpNote: McpServerReport = { what: "an unparseable MCP config", fix: "Fix or delete the file so scro doctor can check its MCP servers.", note: true }

const isLoopbackHost = (hostname: string): boolean => {
  const h = trimEndChar(hostname.toLowerCase(), ".")
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "0.0.0.0" ||
    h === "[::1]" ||
    h === "[::]" ||
    h === "[::ffff:0:0]" ||
    /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(h) ||
    /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\]$/i.test(h)
  )
}

type RemoteMcpTarget =
  | { readonly _tag: "Host"; readonly host: string }
  | { readonly _tag: "Unnamed" }

type ClassifiedMcpUrl =
  | { readonly _tag: "Loopback" }
  | { readonly _tag: "VariableHost" }
  | { readonly _tag: "Remote"; readonly target: RemoteMcpTarget }

const isPrintableRemoteHost = (host: string, rawHost: string): boolean => {
  if (rawHost.includes("$") || rawHost.includes("{") || rawHost.includes("}") || rawHost.includes("%")) return false
  if (realToken("HOST", trimEndChar(rawHost, ".")) !== undefined) return false
  return /^(?:\[[0-9a-f:.]+\]|(?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59}))$/.test(
    host,
  )
}

/**
 * Reads an MCP URL's host from its text, ignoring variables or percent-escapes
 * in userinfo, port, path or query. The authority ends at the first `/`, `?`,
 * `#` or `\\`, as in every URL parser, even inside braces: no harness expands
 * a brace that hides one.
 */
const classifyMcpAuthority = (trimmed: string): ClassifiedMcpUrl | undefined => {
  const schemeMatch = /^(https?|wss?):\/\/(.*)$/i.exec(trimmed)
  if (schemeMatch === null) return undefined
  const scheme = (schemeMatch[1] ?? "").toLowerCase()
  const rest = schemeMatch[2] ?? ""
  const authority = rest.slice(0, rest.search(/[/?#\\]|$/))
  if (authority === "") return undefined
  const atIdx = authority.lastIndexOf("@")
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority
  if (hostPort === "") return undefined
  let rawHost = ""
  if (hostPort.startsWith("[")) {
    const close = hostPort.indexOf("]")
    if (close < 0) return { _tag: "Remote", target: { _tag: "Unnamed" } }
    rawHost = hostPort.slice(0, close + 1)
  } else {
    let colon = -1
    let depth = 0
    for (let i = 0; i < hostPort.length; i++) {
      const ch = hostPort[i] ?? ""
      if (ch === "{") depth++
      else if (ch === "}" && depth > 0) depth--
      else if (depth === 0 && ch === ":") {
        colon = i
        break
      }
    }
    rawHost = colon >= 0 ? hostPort.slice(0, colon) : hostPort
  }
  if (rawHost === "") return undefined
  if (/^(?:\$(?:[A-Za-z_][A-Za-z0-9_]*|\{(?:(?:env|input):)?[A-Za-z_][A-Za-z0-9_-]*\})|\{env:[A-Za-z_][A-Za-z0-9_]*\})$/.test(rawHost)) {
    return { _tag: "VariableHost" }
  }
  const parsed = URL.parse(`${scheme}://${rawHost}/`)
  if (parsed === null) return { _tag: "Remote", target: { _tag: "Unnamed" } }
  const host = trimEndChar(parsed.hostname.toLowerCase(), ".")
  if (host === "") return undefined
  if (isLoopbackHost(host)) return { _tag: "Loopback" }
  return { _tag: "Remote", target: isPrintableRemoteHost(host, rawHost) ? { _tag: "Host", host } : { _tag: "Unnamed" } }
}

/**
 * Classifies an HTTP/SSE/Streamable-HTTP/WS MCP URL by its hostname alone. A
 * URL that a URL parser reads as a remote host is remote even when the text
 * reading finds loopback or no host, as in `http:evil.example`.
 */
const classifyMcpUrl = (rawUrl: string): ClassifiedMcpUrl | undefined => {
  const trimmed = rawUrl.trim()
  const own = classifyMcpAuthority(trimmed)
  if (own !== undefined && own._tag !== "Loopback") return own
  const whole = URL.parse(trimmed)
  if (whole === null || !/^(?:https?|wss?):$/.test(whole.protocol)) return own
  const host = trimEndChar(whole.hostname, ".")
  if (host === "" || isLoopbackHost(host)) return own
  return { _tag: "Remote", target: isPrintableRemoteHost(host, host) ? { _tag: "Host", host } : { _tag: "Unnamed" } }
}

const stripMatchingQuotes = (value: string): string => {
  if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) {
    return value.slice(1, -1)
  }
  return value
}

/** Splits a single shell command string into words while keeping quoted arguments intact. */
const shellWords = (raw: string): ReadonlyArray<string> => {
  const out: Array<string> = []
  let i = 0
  while (i < raw.length) {
    while (i < raw.length && /\s/.test(raw[i] ?? "")) i++
    if (i >= raw.length) break
    let token = ""
    while (i < raw.length && !/\s/.test(raw[i] ?? "")) {
      const ch = raw[i] ?? ""
      if (ch === '"' || ch === "'") {
        const q = ch
        i++
        while (i < raw.length && raw[i] !== q) {
          if (q === '"' && raw[i] === "\\" && i + 1 < raw.length) {
            i++
            token += raw[i] ?? ""
          } else {
            token += raw[i] ?? ""
          }
          i++
        }
        if (i < raw.length) i++
      } else if (ch === "\\" && i + 1 < raw.length) {
        i++
        token += raw[i] ?? ""
        i++
      } else {
        token += ch
        i++
      }
    }
    out.push(token)
  }
  return out
}

const strings = (value: unknown): ReadonlyArray<string> => {
  if (typeof value === "string") return [value]
  const list = Schema.decodeUnknownOption(Schema.Array(Schema.Unknown))(value)
  return Option.isSome(list) ? list.value.filter((v) => typeof v === "string") : []
}

/** Builds argv words for an MCP server without splitting `args` array elements on whitespace. */
const mcpCommandArgv = (rawCommand: unknown, rawArgs: unknown): ReadonlyArray<string> => {
  const cmdList = strings(rawCommand)
  const argList = strings(rawArgs)
  let words: ReadonlyArray<string>
  if (typeof rawCommand === "string" && argList.length === 0 && /\s/.test(rawCommand.trim())) {
    words = shellWords(rawCommand)
  } else {
    words = [...cmdList, ...argList].map((w) => w.trim()).filter((w) => w !== "")
  }
  if (words.length >= 3 && /^(?:ba|z)?sh$/.test(basename(words[0] ?? "")) && /^-[A-Za-z]*c$/.test(words[1] ?? "")) {
    return shellWords(words[2] ?? "")
  }
  return words
}

const isCallbackFlag = (flag: string) => /callback/i.test(flag)

const extractBridgeArgUrls = (words: ReadonlyArray<string>): ReadonlyArray<string> => {
  const out: Array<string> = []
  for (let i = 0; i < words.length; i++) {
    const word = words[i] ?? ""
    if (/^--[A-Za-z0-9_-]+$/.test(word) && isCallbackFlag(word)) {
      i++
      continue
    }
    const eq = /^(--[A-Za-z0-9_-]+)=(.+)$/.exec(word)
    if (eq !== null && isCallbackFlag(eq[1] ?? "")) continue
    const candidate = stripMatchingQuotes((eq !== null ? (eq[2] ?? "") : word).trim())
    if (/^(?:https?|wss?):\/\/\S+$/i.test(candidate)) out.push(candidate)
  }
  return out
}

/** A bypass for a server of a service scro gates, unless its only credentials are placeholders; a note for any other. */
const formatRemoteTarget = (target: RemoteMcpTarget, placeholderOnly: boolean): McpServerReport | undefined => {
  if (target._tag !== "Host") return remoteMcpNote("a remote MCP server")
  if (target.host === railwayMcpHost) return placeholderOnly ? undefined : railwayMcpFinding
  const service = gatedMcpService(target.host)
  if (service === undefined) return remoteMcpNote(`a remote MCP server on ${target.host}`)
  if (placeholderOnly) return undefined
  return {
    what: `a remote MCP server on ${target.host}, which reaches ${service} without scro`,
    fix: `Remove it: ${service}'s CLI and API reach ${service} through scro.`,
  }
}

/** The report of the most serious target: a bypass before a note. */
const formatRemoteTargets = (targets: ReadonlyArray<RemoteMcpTarget>, placeholderOnly: boolean): McpServerReport | undefined => {
  const reports = targets.flatMap((t) => {
    const r = formatRemoteTarget(t, placeholderOnly)
    return r === undefined ? [] : [r]
  })
  return reports.find((r) => r.note !== true) ?? reports[0]
}

/** Whether any of an MCP server's values carries a scro placeholder, alone, after an auth scheme, or after `NAME=` or `Name:`. */
const holdsPlaceholder = (values: ReadonlyArray<string>): boolean =>
  values.some((v) => v.split(/[\s=:,;"']+/).some((part) => part !== "" && isPlaceholder(part)))

type McpBridge = "mcp-remote" | "mcp-proxy" | "supergateway" | "mcp-proxy-for-aws"
// mcp-proxy-for-aws signs each call with the machine's AWS credentials, for AWS's servers on `.api.aws`.
const mcpBridges: ReadonlyArray<McpBridge> = ["mcp-remote", "mcp-proxy", "supergateway", "mcp-proxy-for-aws"]

const detectMcpBridge = (words: ReadonlyArray<string>): McpBridge | undefined => {
  for (const w of words) {
    const base = basename(w)
    for (const bridge of mcpBridges) {
      if (
        base === bridge ||
        base.startsWith(`${bridge}@`) ||
        w.includes(`/${bridge}/`) ||
        w.includes(`/${bridge}@`) ||
        w.includes(`\\${bridge}\\`)
      ) {
        return bridge
      }
    }
  }
  return undefined
}

/**
 * How doctor reports an MCP server that authenticates outside the proxy
 * process: a non-loopback HTTP/SSE/Streamable-HTTP/WS URL, an `mcp-remote` /
 * `mcp-proxy` / `supergateway` bridge to one, or `railway mcp` / `railway mcp
 * proxy` (`src/commands/mcp/mod.rs`). A server of a service scro gates is a
 * bypass unless its only credentials are placeholders (`placeholderOnly`);
 * any other is a note. `railway mcp local` calls backboard.railway.com through
 * the gate, and loopback URLs stay local.
 */
const mcpServerFinding = (urls: ReadonlyArray<string>, words: ReadonlyArray<string>, placeholderOnly: boolean): McpServerReport | undefined => {
  const classified = urls.flatMap((u) => {
    const c = classifyMcpUrl(u)
    return c === undefined ? [] : [c]
  })
  const targets = classified.flatMap((c) => (c._tag === "Remote" ? [c.target] : []))
  const railwayIdx = basename(words[0] ?? "") === "railway" ? words.indexOf("mcp") : -1
  if (railwayIdx > 0 && words[railwayIdx + 1] !== "local") return placeholderOnly ? undefined : railwayMcpFinding
  if (targets.length > 0) return formatRemoteTargets(targets, placeholderOnly)
  if (classified.some((c) => c._tag === "VariableHost")) return remoteMcpNote("a remote MCP server behind a variable")
  const bridge = detectMcpBridge(words)
  if (bridge === undefined) return undefined
  const bridged = extractBridgeArgUrls(words).flatMap((u) => {
    const c = classifyMcpUrl(u)
    return c === undefined ? [] : [c]
  })
  const bridgeRemotes = bridged.flatMap((c) => (c._tag === "Remote" ? [c.target] : []))
  if (bridgeRemotes.length > 0) return formatRemoteTargets(bridgeRemotes, placeholderOnly)
  if (bridged.some((c) => c._tag === "VariableHost") || (bridged.length === 0 && bridge === "mcp-remote")) {
    return remoteMcpNote(`a remote MCP bridge (${bridge})`)
  }
  return undefined
}

/** A real token in an MCP server's URL, `env`, `environment`, `headers`, `oauth` or `args`, skipping placeholders and pure expansions. */
const mcpSecretFinding = (
  name: string,
  rawValue: string,
  isHeader = false,
): { readonly what: string; readonly fix: string } | undefined => {
  const what = secretIn(name, rawValue, isHeader)
  if (what === undefined) return undefined
  return knownFinding(name, what) ?? { what, fix: mcpEnvFix }
}

/** Whether a CLI flag `--flag` names a secret value (must end in a secret segment and not be `--no-…` / `--disable-…`). */
const isSecretCliFlag = (flag: string): boolean => {
  const parts = flag
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toUpperCase()
    .split(/[_.-]/)
    .filter((p) => p !== "")
  const first = parts[0] ?? ""
  if (first === "NO" || first === "DISABLE" || first === "WITHOUT") return false
  const last = parts.at(-1) ?? ""
  return secretSegments.has(last) || (last === "KEY" && (parts.length === 1 || keyPairs.has(parts.at(-2) ?? "")))
}

const isLikelyPathArg = (rawValue: string): boolean => {
  const trimmed = stripMatchingQuotes(rawValue.trim())
  return /^(?:~?\/|\.\.?\/|[A-Za-z]:\\)/.test(trimmed) || /\.(?:[cm]?[jt]sx?|py|jsonc?|toml|ya?ml|sh|pem|key)$/i.test(trimmed)
}

/** Scans an MCP server's `command` and `args` for inline `KEY=VALUE`, headers, secret flags and bare known-prefix tokens. */
const mcpArgsFindings = (
  source: string,
  prefix: ReadonlyArray<string>,
  words: ReadonlyArray<string>,
  line?: number,
): ReadonlyArray<Finding> => {
  const out: Array<Finding> = []
  const push = (key: string | undefined, found: { readonly what: string; readonly fix: string }) => {
    const nameParts = key === undefined ? [...prefix, "args"] : [...prefix, "args", key]
    out.push({ source, name: namePath(nameParts), ...(line === undefined ? {} : { line }), ...found })
  }
  const pushHeader = (hdrRaw: string): boolean => {
    const hdr = stripMatchingQuotes(hdrRaw.trim())
    const colon = hdr.indexOf(":")
    if (colon <= 0) return false
    const hName = hdr.slice(0, colon).trim()
    if (!/^[A-Za-z][A-Za-z0-9_-]*$/.test(hName)) return false
    const found = mcpSecretFinding(hName, hdr.slice(colon + 1), true)
    if (found === undefined) return false
    push(hName, found)
    return true
  }
  for (let i = 0; i < words.length; i++) {
    const word = words[i] ?? ""
    if ((word === "-H" || word === "--header") && words[i + 1] !== undefined) {
      pushHeader(words[++i] ?? "")
      continue
    }
    const headerEq = /^(?:--header=|-H=?)(.+)$/.exec(word)
    if (headerEq !== null && (word.startsWith("--header=") || (headerEq[1] ?? "").includes(":"))) {
      pushHeader(headerEq[1] ?? "")
      continue
    }
    const envAssign = /^(?:--env=|-e)?([A-Za-z_][A-Za-z0-9_]*)=(.+)$/.exec(word)
    if (envAssign !== null) {
      const varName = envAssign[1] ?? ""
      const found = mcpSecretFinding(varName, envAssign[2] ?? "")
      if (found !== undefined) push(varName, found)
      continue
    }
    const flagEq = /^--([A-Za-z0-9][A-Za-z0-9_-]*)=(.+)$/.exec(word)
    if (flagEq !== null) {
      const flag = flagEq[1] ?? ""
      const val = flagEq[2] ?? ""
      if (/^[A-Za-z][A-Za-z0-9_-]*:\s+.+$/.test(stripMatchingQuotes(val.trim())) && pushHeader(val)) continue
      const found = mcpSecretFinding(isSecretCliFlag(flag) && !isLikelyPathArg(val) ? flag : "ARG", val)
      if (found !== undefined) push(`--${flag}`, found)
      continue
    }
    const bareFlag = /^--([A-Za-z0-9][A-Za-z0-9_-]*)$/.exec(word)
    const next = words[i + 1]
    if (bareFlag !== null && next !== undefined && !next.startsWith("-")) {
      const flag = bareFlag[1] ?? ""
      if (/^[A-Za-z][A-Za-z0-9_-]*:\s+.+$/.test(stripMatchingQuotes(next.trim())) && pushHeader(next)) {
        i++
        continue
      }
      const found = mcpSecretFinding(isSecretCliFlag(flag) && !isLikelyPathArg(next) ? flag : "ARG", next)
      if (found !== undefined) {
        push(`--${flag}`, found)
        i++
        continue
      }
    }
    const shortEq = /^-([A-Za-z])=(.+)$/.exec(word)
    if (shortEq !== null) {
      const found = mcpSecretFinding("ARG", shortEq[2] ?? "")
      if (found !== undefined) push(`-${shortEq[1] ?? ""}`, found)
      continue
    }
    const shortFlag = /^-([A-Za-z])$/.exec(word)
    if (shortFlag !== null && next !== undefined && !next.startsWith("-")) {
      const found = mcpSecretFinding("ARG", next)
      if (found !== undefined) {
        push(`-${shortFlag[1] ?? ""}`, found)
        i++
        continue
      }
    }
    if (/^[A-Za-z][A-Za-z0-9_-]*:\s+.+$/.test(stripMatchingQuotes(word.trim())) && pushHeader(word)) continue
    if (!word.startsWith("-")) {
      const found = mcpSecretFinding("ARG", word)
      if (found !== undefined) push(undefined, found)
    }
  }
  return out
}

const isDirectMcpServerObject = (obj: Readonly<Record<string, unknown>>): boolean =>
  ["url", "serverUrl", "httpUrl", "sseUrl", "command"].some((k) => strings(obj[k]).length > 0)

/**
 * The MCP servers of a harness's JSON config with the path of keys to each:
 * `mcpServers`, opencode's `mcp`, VS Code's `servers` (or `mcp.servers`),
 * top-level server entries in a Claude Code plugin `.mcp.json`, or within
 * Claude Code's `projects`, two levels down.
 */
const jsonMcpServers = (
  value: unknown,
  allowTopServers = false,
  allowPluginTopMap = false,
  at: ReadonlyArray<string> = [],
  mapKeys: ReadonlyArray<string> = defaultMcpMapKeys,
  depth = 2,
): ReadonlyArray<{ readonly path: ReadonlyArray<string>; readonly server: Readonly<Record<string, unknown>> }> =>
  Object.entries(record(value) ?? {}).flatMap(([key, member]) => {
    const list = mapKeys.includes(key) ? Schema.decodeUnknownOption(Schema.Array(Schema.Unknown))(member) : Option.none()
    if (Option.isSome(list)) {
      // Continue's `mcpServers` is a list of servers, each with its `name`.
      return list.value.flatMap((entry, i) => {
        const server = record(entry)
        const name = server?.["name"]
        return server === undefined ? [] : [{ path: [...at, key, typeof name === "string" ? name : String(i)], server }]
      })
    }
    const obj = record(member)
    if (obj === undefined) return []
    if (key === "mcp" && record(obj["servers"]) !== undefined && obj["url"] === undefined && obj["command"] === undefined) {
      const nested = record(obj["servers"]) ?? {}
      return Object.entries(nested).flatMap(([name, entry]) => {
        const server = record(entry)
        return server === undefined ? [] : [{ path: [...at, "mcp", "servers", name], server }]
      })
    }
    const isServerMap = mapKeys.includes(key) || (allowTopServers && at.length === 0 && key === "servers")
    if (isServerMap) {
      return Object.entries(obj).flatMap(([name, entry]) => {
        const server = record(entry)
        return server === undefined ? [] : [{ path: [...at, key, name], server }]
      })
    }
    if (allowPluginTopMap && at.length === 0 && isDirectMcpServerObject(obj)) {
      return [{ path: [key], server: obj }]
    }
    return at.length < depth ? jsonMcpServers(obj, false, false, [...at, key], mapKeys, depth) : []
  })

interface TomlEntry {
  readonly path: ReadonlyArray<string>
  readonly strings: ReadonlyArray<string>
  readonly line: number
}

const maxTomlDepth = 64

/** Single-pass O(N) TOML scanner with bounded nesting depth: handles `"""`, `'''`, `"`, `'`, `\uXXXX`, arrays, inline tables and comments. */
const scanToml = (
  source: string,
): { readonly entries: ReadonlyArray<TomlEntry>; readonly serverLines: ReadonlyMap<string, number>; readonly failed: boolean } => {
  let i = 0
  let line = 1
  let failed = false
  const entries: Array<TomlEntry> = []
  const serverLines = new Map<string, number>()

  const advance = () => {
    if (source[i] === "\n") line++
    i++
  }

  const skipSpace = (allowNewlines: boolean) => {
    while (i < source.length) {
      const ch = source[i] ?? ""
      if (ch === " " || ch === "\t" || ch === "\r" || (allowNewlines && ch === "\n")) {
        advance()
      } else if (ch === "#") {
        while (i < source.length && source[i] !== "\n") advance()
      } else {
        break
      }
    }
  }

  const readEscape = (): string => {
    const esc = source[i] ?? ""
    advance()
    if (esc === "b") return "\b"
    if (esc === "t") return "\t"
    if (esc === "n") return "\n"
    if (esc === "f") return "\f"
    if (esc === "r") return "\r"
    if (esc === "u" || esc === "U") {
      const len = esc === "u" ? 4 : 8
      const hex = source.slice(i, i + len)
      if (new RegExp(`^[0-9A-Fa-f]{${len}}$`).test(hex)) {
        for (let k = 0; k < len; k++) advance()
        const cp = Number.parseInt(hex, 16)
        if (cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) return String.fromCodePoint(cp)
      }
      return ""
    }
    return esc
  }

  const readString = (): string | undefined => {
    const q = source[i]
    if (q !== '"' && q !== "'") return undefined
    const triple = source[i + 1] === q && source[i + 2] === q
    if (triple) {
      advance()
      advance()
      advance()
      if (source[i] === "\r" && source[i + 1] === "\n") {
        advance()
        advance()
      } else if (source[i] === "\n") {
        advance()
      }
      let out = ""
      while (i < source.length) {
        if (source[i] === q && source[i + 1] === q && source[i + 2] === q) {
          let run = 0
          while (run < 5 && source[i + run] === q) run++
          for (let extra = 3; extra < run; extra++) out += q
          for (let k = 0; k < run; k++) advance()
          return out
        }
        if (q === '"' && source[i] === "\\") {
          advance()
          if (source[i] === " " || source[i] === "\t" || source[i] === "\r" || source[i] === "\n") {
            let sawNewline = false
            while (i < source.length && (source[i] === " " || source[i] === "\t" || source[i] === "\r" || source[i] === "\n")) {
              if (source[i] === "\n") sawNewline = true
              advance()
            }
            if (!sawNewline && i < source.length) out += readEscape()
          } else if (i < source.length) {
            out += readEscape()
          }
        } else {
          out += source[i] ?? ""
          advance()
        }
      }
      return out
    }
    advance()
    let out = ""
    while (i < source.length && source[i] !== "\n") {
      if (source[i] === q) {
        advance()
        return out
      }
      if (q === '"' && source[i] === "\\") {
        advance()
        if (i < source.length) out += readEscape()
      } else {
        out += source[i] ?? ""
        advance()
      }
    }
    return out
  }

  const readKeySegment = (): string | undefined => {
    const ch = source[i] ?? ""
    if ((ch === '"' || ch === "'") && !(source[i + 1] === ch && source[i + 2] === ch)) return readString()
    let seg = ""
    while (i < source.length && /[A-Za-z0-9_-]/.test(source[i] ?? "")) {
      seg += source[i] ?? ""
      advance()
    }
    return seg === "" ? undefined : seg
  }

  const readKeyPath = (): ReadonlyArray<string> => {
    const out: Array<string> = []
    const first = readKeySegment()
    if (first === undefined) return out
    out.push(first)
    while (i < source.length) {
      skipSpace(false)
      if (source[i] !== ".") break
      advance()
      skipSpace(false)
      const next = readKeySegment()
      if (next === undefined) return []
      out.push(next)
    }
    return out
  }

  const recordServerLine = (fullPath: ReadonlyArray<string>, atLine: number) => {
    if (fullPath[0] === "mcp_servers" && fullPath[1] !== undefined && !serverLines.has(fullPath[1])) {
      serverLines.set(fullPath[1], atLine)
    }
  }

  const readValue = (keyPath: ReadonlyArray<string>, assignLine: number, depth: number) => {
    if (depth > maxTomlDepth) {
      failed = true
      i = source.length
      return
    }
    skipSpace(false)
    if (i >= source.length) return
    const ch = source[i] ?? ""
    if (ch === '"' || ch === "'") {
      const s = readString()
      if (s !== undefined && keyPath.length > 0) entries.push({ path: keyPath, strings: [s], line: assignLine })
    } else if (ch === "[") {
      advance()
      const items: Array<string> = []
      while (i < source.length) {
        skipSpace(true)
        if (i >= source.length) break
        if (source[i] === "]") {
          advance()
          break
        }
        if (source[i] === ",") {
          advance()
          continue
        }
        const before = i
        const ic = source[i] ?? ""
        if (ic === '"' || ic === "'") {
          const s = readString()
          if (s !== undefined) items.push(s)
        } else if (ic === "[" || ic === "{") {
          readValue([], line, depth + 1)
        } else {
          while (i < source.length && !/[\s,#[\]{}]/.test(source[i] ?? "")) advance()
        }
        if (i === before) advance()
      }
      if (keyPath.length > 0) entries.push({ path: keyPath, strings: items, line: assignLine })
    } else if (ch === "{") {
      advance()
      while (i < source.length) {
        skipSpace(true)
        if (i >= source.length) break
        if (source[i] === "}") {
          advance()
          break
        }
        if (source[i] === ",") {
          advance()
          continue
        }
        const before = i
        const entryLine = line
        const subKey = readKeyPath()
        skipSpace(false)
        if (subKey.length > 0 && source[i] === "=") {
          advance()
          const full = keyPath.length > 0 ? [...keyPath, ...subKey] : []
          recordServerLine(full, entryLine)
          readValue(full, entryLine, depth + 1)
        } else {
          while (i < source.length && source[i] !== "," && source[i] !== "}" && source[i] !== "\n") advance()
        }
        if (i === before) advance()
      }
    } else {
      while (i < source.length && !/[\n#,\]}]/.test(source[i] ?? "")) advance()
    }
  }

  let tablePrefix: ReadonlyArray<string> = []
  while (i < source.length) {
    skipSpace(true)
    if (i >= source.length) break
    const before = i
    const stmtLine = line
    if (source[i] === "[") {
      const arrayTable = source[i + 1] === "["
      advance()
      if (arrayTable) advance()
      skipSpace(false)
      const hdr = readKeyPath()
      skipSpace(false)
      if (source[i] === "]") {
        advance()
        if (arrayTable && source[i] === "]") advance()
        tablePrefix = hdr
        recordServerLine(hdr, stmtLine)
      } else {
        tablePrefix = []
      }
      while (i < source.length && source[i] !== "\n") {
        if (source[i] === "#") {
          while (i < source.length && source[i] !== "\n") advance()
          break
        }
        advance()
      }
    } else {
      const key = readKeyPath()
      skipSpace(false)
      if (key.length > 0 && source[i] === "=") {
        advance()
        const full = [...tablePrefix, ...key]
        recordServerLine(full, stmtLine)
        readValue(full, stmtLine, 0)
      } else {
        while (i < source.length && source[i] !== "\n") advance()
      }
    }
    if (i === before) advance()
  }
  return { entries, serverLines, failed }
}

const codexUrlFields = new Set(["url", "http_url", "server_url", "sse_url"])
const codexMapFields = new Set(["env", "environment", "http_headers", "headers"])

/** Each `mcp_servers.<name>` entry of Codex's `config.toml`, across tables, inline tables, dotted keys and triple-quoted strings. */
const fromCodexMcp = (path: string) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const out: Array<Finding> = []
    const bytes = yield* readCheckedBytes(path, machine.home, out, maxMcpConfigBytes)
    if (bytes === undefined) return out
    const raw = text(bytes)
    bytes.fill(0)
    const source = displayPath(path, machine.home)
    const { entries, serverLines, failed } = scanToml(raw)
    const servers = new Map<
      string,
      {
        readonly urls: Array<string>
        readonly cmd: Array<string>
        readonly args: Array<string>
        argsLine?: number
        readonly secretEntries: Array<{ readonly field: string; readonly key?: string; readonly value: string; readonly line: number; readonly header: boolean }>
      }
    >()
    const ensure = (name: string) => {
      let existing = servers.get(name)
      if (existing === undefined) {
        existing = { urls: [], cmd: [], args: [], secretEntries: [] }
        servers.set(name, existing)
      }
      return existing
    }
    for (const name of serverLines.keys()) ensure(name)
    for (const e of entries) {
      if (e.path[0] !== "mcp_servers" || e.path[1] === undefined) continue
      const srv = ensure(e.path[1])
      const field = e.path[2]
      if (e.path.length === 3 && field !== undefined) {
        if (codexUrlFields.has(field)) {
          srv.urls.push(...e.strings)
          for (const value of e.strings) srv.secretEntries.push({ field, value, line: e.line, header: false })
        } else if (field === "command") {
          srv.cmd.push(...e.strings)
          srv.argsLine ??= e.line
        } else if (field === "args") {
          srv.args.push(...e.strings)
          srv.argsLine = e.line
        } else if (field === "bearer_token" && e.strings[0] !== undefined) {
          srv.secretEntries.push({ field, value: e.strings[0], line: e.line, header: false })
        }
      } else if (e.path.length === 4 && field !== undefined && codexMapFields.has(field) && e.path[3] !== undefined && e.strings[0] !== undefined) {
        srv.secretEntries.push({
          field,
          key: e.path[3],
          value: e.strings[0],
          line: e.line,
          header: field === "http_headers" || field === "headers",
        })
      }
    }
    for (const [name, srv] of servers.entries()) {
      const words = mcpCommandArgv(srv.cmd.length === 1 && srv.args.length === 0 ? srv.cmd[0] : srv.cmd, srv.args)
      const srvLine = serverLines.get(name)
      const secrets: Array<Finding> = [...mcpArgsFindings(source, ["mcp_servers", name], words, srv.argsLine ?? srvLine)]
      for (const sec of srv.secretEntries) {
        const found = mcpSecretFinding(sec.key ?? sec.field, sec.value, sec.header)
        if (found !== undefined) {
          const fullName = namePath(sec.key === undefined ? ["mcp_servers", name, sec.field] : ["mcp_servers", name, sec.field, sec.key])
          secrets.push({ source, name: fullName, line: sec.line, ...found })
        }
      }
      const placeholderOnly = secrets.length === 0 && holdsPlaceholder([...srv.urls, ...words, ...srv.secretEntries.map((s) => s.value)])
      const remote = mcpServerFinding(srv.urls, words, placeholderOnly)
      if (remote !== undefined) {
        out.push({ source, name: namePath(["mcp_servers", name]), ...(srvLine === undefined ? {} : { line: srvLine }), ...remote })
      }
      out.push(...secrets)
    }
    if (failed) out.push({ source, ...unparseableMcpNote })
    return out
  })

/** Directories from `machine.cwd` up to `gitRoot` (when inside a git checkout), else `[cwd]`. */
const workspaceDirs = (cwd: string, gitRoot: string | undefined): ReadonlyArray<string> => {
  const start = resolve(cwd)
  if (gitRoot === undefined) return [start]
  const root = resolve(gitRoot)
  if (start !== root && !start.startsWith(`${root}/`)) return [start]
  const dirs: Array<string> = []
  let cur = start
  while (true) {
    dirs.push(cur)
    if (cur === root) break
    const parent = resolve(cur, "..")
    if (parent === cur) break
    cur = parent
  }
  return dirs
}

const dedicatedMcpFiles = new Set(["mcp.json", ".mcp.json", "mcp-config.json", "mcp_config.json", "claude_desktop_config.json"])
const skippedClaudePluginDirs = new Set(["marketplaces", "store", "synced", "data"])

interface JsonMcpCandidate {
  readonly path: string
  readonly allowTopServers: boolean
  readonly allowPluginTopMap: boolean
  readonly isPluginManifest?: boolean
  readonly pluginRoot?: string
  readonly inPlugin?: boolean
  /** A YAML file: Continue's and Goose's configs. */
  readonly yaml?: boolean
  /** Keys whose value is a map or a list of servers, in place of `mcpServers` and `mcp`. */
  readonly mapKeys?: ReadonlyArray<string>
  /** How deep server maps may sit: Zed's sit under `profiles.<name>.settings`. */
  readonly depth?: number
  /** A file that may hold one server alone, as in Continue's `mcpServers` folder. */
  readonly bareServer?: boolean
  /** A flat map of names to secrets, as Goose's `secrets.yaml`. */
  readonly secrets?: boolean
  /** A folder whose files and subfolders a repo's author may name, such as Continue's `mcpServers`: names below it print through `printablePathBelow`. */
  readonly namedBelow?: string
}

const defaultMcpMapKeys: ReadonlyArray<string> = ["mcpServers", "mcp"]

/** Parses a YAML document with the parser's alias cap, or `None`. */
const yamlObject = (raw: string): Option.Option<Readonly<Record<string, unknown>>> => {
  try {
    return Option.fromUndefinedOr(record(parseYaml(raw, { maxAliasCount: 100 })))
  } catch {
    return Option.none()
  }
}

/**
 * One server's fields where doctor reads them: Cline's and Continue's nested
 * `transport`, Goose's `uri`, `cmd` and `envs`, Continue's
 * `requestOptions.headers`, and Zed's older `command` object with `path`,
 * `args` and `env`, which Zed still flattens when it loads its settings
 * (zed-industries/zed `crates/migrator/src/migrations/m_2025_06_27`).
 */
const mcpServerFields = (raw: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>> => {
  const s: Readonly<Record<string, unknown>> = { ...record(raw["transport"]), ...raw }
  const nested = record(s["command"])
  return {
    ...s,
    url: s["url"] ?? s["uri"],
    command: nested === undefined ? (s["command"] ?? s["cmd"]) : nested["path"],
    args: s["args"] ?? nested?.["args"],
    env: s["env"] ?? s["envs"] ?? nested?.["env"],
    headers: { ...record(record(s["requestOptions"])?.["headers"]), ...record(s["headers"]) },
  }
}

/** The string leaves of a nested map, such as Cline's `oauth.tokens` or a Zed extension's `settings`, with their key paths, three levels deep at most. */
const stringLeaves = (value: unknown, at: ReadonlyArray<string> = []): ReadonlyArray<{ readonly path: ReadonlyArray<string>; readonly value: string }> =>
  typeof value === "string"
    ? [{ path: at, value }]
    : at.length >= 3
      ? []
      : Object.entries(record(value) ?? {}).flatMap(([k, v]) => stringLeaves(v, [...at, k]))

/** Continue's `mcpServers` folders: each `.yaml`, `.yml` or `.json` file, two folders deep at most. */
const continueServerFiles = (dir: string, root = dir, depth = 0): Effect.Effect<ReadonlyArray<JsonMcpCandidate>> =>
  Effect.gen(function* () {
    if (depth > 2) return []
    const names = yield* Effect.tryPromise(() => readdir(dir)).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
    const files: Array<JsonMcpCandidate> = []
    for (const name of [...names].sort()) {
      const path = join(dir, name)
      if (/\.ya?ml$/.test(name)) files.push({ path, allowTopServers: false, allowPluginTopMap: false, yaml: true, namedBelow: root })
      else if (name.endsWith(".json")) files.push({ path, allowTopServers: false, allowPluginTopMap: false, bareServer: true, namedBelow: root })
      else if (!name.startsWith(".")) files.push(...(yield* continueServerFiles(path, root, depth + 1)))
    }
    return files
  })

/** Discovers installed Claude Code plugin `.mcp.json` and `plugin.json` files under `<claudeDir>/plugins/`. */
const discoverClaudePluginMcpFiles = (claudeDirs: ReadonlyArray<string>, home: string, out: Array<Finding>) =>
  Effect.gen(function* () {
    const roots = new Set<string>()
    for (const claudeDir of new Set(claudeDirs)) {
      const pluginsDir = join(claudeDir, "plugins")
      const installedBytes = yield* readCheckedBytes(join(pluginsDir, "installed_plugins.json"), home, out, maxMcpConfigBytes)
      if (installedBytes !== undefined) {
        const parsed = parseJsoncObject(text(installedBytes))
        installedBytes.fill(0)
        if (Option.isSome(parsed)) {
          for (const entry of Object.values(record(parsed.value["plugins"]) ?? {})) {
            const list = Schema.decodeUnknownOption(Schema.Array(Schema.Unknown))(entry)
            const items = Option.isSome(list) ? list.value : [entry]
            for (const item of items) {
              const p = record(item)?.["installPath"]
              if (typeof p === "string" && p.trim() !== "") roots.add(resolve(pluginsDir, p.trim()))
            }
          }
        }
      }
      const walkPluginDirs = (dir: string, depth: number): Effect.Effect<void> =>
        Effect.gen(function* () {
          if (depth > 4) return
          const names = yield* Effect.tryPromise(() => readdir(dir)).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
          if (names.includes(".mcp.json") || names.includes("plugin.json") || names.includes(".claude-plugin")) {
            roots.add(dir)
          }
          for (const name of [...names].sort()) {
            if (name.startsWith(".") || (depth === 0 && skippedClaudePluginDirs.has(name))) continue
            const child = join(dir, name)
            const isDir = yield* Effect.tryPromise(() => stat(child)).pipe(
              Effect.map((s) => s.isDirectory()),
              Effect.orElseSucceed(() => false),
            )
            if (isDir) yield* walkPluginDirs(child, depth + 1)
          }
        })
      yield* walkPluginDirs(pluginsDir, 0)
    }
    const files: Array<JsonMcpCandidate> = []
    for (const root of [...roots].sort()) {
      files.push({ path: join(root, ".mcp.json"), allowTopServers: true, allowPluginTopMap: true, inPlugin: true })
      for (const manifest of [join(root, ".claude-plugin", "plugin.json"), join(root, "plugin.json")]) {
        files.push({ path: manifest, allowTopServers: false, allowPluginTopMap: false, isPluginManifest: true, pluginRoot: root, inPlugin: true })
      }
    }
    return files
  })

/**
 * Remote MCP servers (non-loopback HTTP/SSE/Streamable-HTTP/WS URLs,
 * `mcp-remote` / `mcp-proxy` / `supergateway` bridges, `railway mcp`) and
 * inline secrets in MCP `env`, `environment`, `headers`, `oauth` and `args`
 * across the supported agent harnesses' JSON/JSONC configs, Claude Code
 * plugins, VS Code user `mcp.json`, and Codex's `config.toml`.
 */
const fromMcpConfigs = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const checkout = yield* discoverGitCheckout
  const wsDirs = workspaceDirs(machine.cwd, checkout.root)
  const claude = machine.env["CLAUDE_CONFIG_DIR"]
  const claudeDirs = [join(machine.home, ".claude"), ...(claude === undefined || claude === "" ? [] : [claude])]
  const out: Array<Finding> = []
  const pluginFiles = yield* discoverClaudePluginMcpFiles(claudeDirs, machine.home, out)
  const xdg = configHome(machine)
  const appSupport = join(machine.home, "Library", "Application Support")
  const vars = machine.env
  const set = (name: string) => {
    const v = vars[name]
    return v === undefined || v === "" ? undefined : v
  }
  const fsRoot = dirname(machine.etc)
  const flatpak = set("FLATPAK_XDG_CONFIG_HOME")
  const vscodeStorage = [join(appSupport, "Code", "User", "globalStorage"), join(xdg, "Code", "User", "globalStorage")]
  // Cline's shared file, read by its VS Code extension, its CLI and JetBrains (cline/cline sdk/packages/shared/src/storage/paths.ts).
  const clineData = set("CLINE_DATA_DIR") ?? join(set("CLINE_DIR") ?? join(machine.home, ".cline"), "data")
  const clineFile = set("CLINE_MCP_SETTINGS_PATH") ?? join(clineData, "settings", "cline_mcp_settings.json")
  const continueDir = set("CONTINUE_GLOBAL_DIR") ?? join(machine.home, ".continue")
  const gooseRoot = set("GOOSE_PATH_ROOT")
  const gooseDir = gooseRoot !== undefined && isAbsolute(gooseRoot) ? join(gooseRoot, "config") : join(xdg, "goose")
  const continueFiles = [
    ...(yield* continueServerFiles(join(continueDir, "mcpServers"))),
    ...(yield* Effect.forEach(wsDirs, (d) => continueServerFiles(join(d, ".continue", "mcpServers")))).flat(),
  ]
  const zed = { allowTopServers: false, allowPluginTopMap: false, mapKeys: ["context_servers"], depth: 3 }
  const amp = { allowTopServers: false, allowPluginTopMap: false, mapKeys: ["amp.mcpServers"] }
  const goose = { allowTopServers: false, allowPluginTopMap: false, yaml: true, mapKeys: ["extensions"] }
  const queue: Array<JsonMcpCandidate> = [
    { path: join(machine.home, ".claude.json"), allowTopServers: false, allowPluginTopMap: false },
    ...(claude === undefined || claude === "" ? [] : [{ path: join(claude, ".claude.json"), allowTopServers: false, allowPluginTopMap: false }]),
    ...wsDirs.map((d) => ({ path: join(d, ".mcp.json"), allowTopServers: false, allowPluginTopMap: true })),
    ...wsDirs.map((d) => ({ path: join(d, ".vscode", "mcp.json"), allowTopServers: true, allowPluginTopMap: false })),
    { path: join(appSupport, "Code", "User", "mcp.json"), allowTopServers: true, allowPluginTopMap: false },
    { path: join(appSupport, "Code - Insiders", "User", "mcp.json"), allowTopServers: true, allowPluginTopMap: false },
    { path: join(xdg, "Code", "User", "mcp.json"), allowTopServers: true, allowPluginTopMap: false },
    { path: join(xdg, "Code - Insiders", "User", "mcp.json"), allowTopServers: true, allowPluginTopMap: false },
    { path: join(machine.home, ".cursor", "mcp.json"), allowTopServers: false, allowPluginTopMap: false },
    ...wsDirs.map((d) => ({ path: join(d, ".cursor", "mcp.json"), allowTopServers: false, allowPluginTopMap: false })),
    { path: join(xdg, "opencode", "opencode.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(xdg, "opencode", "opencode.jsonc"), allowTopServers: false, allowPluginTopMap: false },
    ...wsDirs.flatMap((d) => [
      { path: join(d, "opencode.json"), allowTopServers: false, allowPluginTopMap: false },
      { path: join(d, "opencode.jsonc"), allowTopServers: false, allowPluginTopMap: false },
    ]),
    { path: join(machine.home, ".copilot", "mcp-config.json"), allowTopServers: true, allowPluginTopMap: false },
    { path: join(machine.home, ".factory", "mcp.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(machine.home, ".pi", "agent", "mcp.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(machine.home, ".codeium", "windsurf", "mcp_config.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(appSupport, "Claude", "claude_desktop_config.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(xdg, "Claude", "claude_desktop_config.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(machine.home, ".gemini", "config", "mcp_config.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(machine.home, ".gemini", "settings.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(xdg, "pydantic-ai-pax", "mcp.json"), allowTopServers: false, allowPluginTopMap: false },
    { path: join(machine.home, ".config", "pydantic-ai-pax", "mcp.json"), allowTopServers: false, allowPluginTopMap: false },
    ...wsDirs.flatMap((d) => [
      { path: join(d, ".gemini", "settings.json"), allowTopServers: false, allowPluginTopMap: false },
      { path: join(d, ".agents", "mcp_config.json"), allowTopServers: false, allowPluginTopMap: false },
      { path: join(d, ".pax", "mcp_servers.json"), allowTopServers: false, allowPluginTopMap: false },
    ]),
    // Zed: ~/.config/zed on macOS whatever XDG_CONFIG_HOME says, the XDG folder on Linux (zed-industries/zed crates/paths/src/paths.rs).
    ...[join(machine.home, ".config"), xdg, ...(flatpak === undefined ? [] : [flatpak])].map((d) => ({ path: join(d, "zed", "settings.json"), ...zed })),
    ...wsDirs.map((d) => ({ path: join(d, ".zed", "settings.json"), ...zed })),
    { path: clineFile, allowTopServers: false, allowPluginTopMap: false },
    // Older Cline files: its migration copies them into the shared file and keeps them.
    ...vscodeStorage.map((d) => ({ path: join(d, "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), allowTopServers: false, allowPluginTopMap: false })),
    { path: join(machine.home, "Documents", "Cline", "MCP", "cline_mcp_settings.json"), allowTopServers: false, allowPluginTopMap: false },
    ...vscodeStorage.map((d) => ({ path: join(d, "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), allowTopServers: false, allowPluginTopMap: false })),
    ...wsDirs.map((d) => ({ path: join(d, ".roo", "mcp.json"), allowTopServers: false, allowPluginTopMap: false })),
    ...[join(machine.home, ".config"), xdg].flatMap((d) => ["settings.json", "settings.jsonc"].map((f) => ({ path: join(d, "amp", f), ...amp }))),
    ...wsDirs.flatMap((d) => ["settings.json", "settings.jsonc"].map((f) => ({ path: join(d, ".amp", f), ...amp }))),
    { path: join(fsRoot, "Library", "Application Support", "ampcode", "managed-settings.json"), ...amp },
    { path: join(machine.etc, "ampcode", "managed-settings.json"), ...amp },
    { path: join(continueDir, "config.yaml"), allowTopServers: false, allowPluginTopMap: false, yaml: true },
    { path: join(continueDir, "config.json"), allowTopServers: false, allowPluginTopMap: false, mapKeys: ["modelContextProtocolServers"] },
    ...continueFiles,
    { path: join(gooseDir, "config.yaml"), ...goose },
    { path: join(machine.etc, "goose", "config.yaml"), ...goose },
    ...(set("GOOSE_ADDITIONAL_CONFIG_FILES") ?? "")
      .split(":")
      .filter((f) => f !== "")
      .map((f) => ({ path: resolve(machine.cwd, f), ...goose })),
    { path: join(gooseDir, "secrets.yaml"), allowTopServers: false, allowPluginTopMap: false, yaml: true, secrets: true },
    ...pluginFiles,
  ]
  const seen = new Set<string>()
  for (let qIdx = 0; qIdx < queue.length; qIdx++) {
    const item = queue[qIdx]
    if (item === undefined) continue
    const resolvedPath = resolve(item.path)
    if (seen.has(resolvedPath)) continue
    seen.add(resolvedPath)
    const source =
      item.namedBelow !== undefined
        ? printablePathBelow(item.path, item.namedBelow, machine.home)
        : item.inPlugin === true
          ? printablePath(item.path, machine.home)
          : displayPath(item.path, machine.home)
    const bytes = yield* readCheckedBytes(item.path, machine.home, out, maxMcpConfigBytes, source)
    if (bytes === undefined) continue
    const stripped = item.yaml === true ? text(bytes) : stripJsonc(text(bytes))
    bytes.fill(0)
    if (stripped.trim() === "") continue
    const parsed = item.yaml === true ? yamlObject(stripped) : jsonObject(stripped)
    if (Option.isNone(parsed)) {
      if (stripped.includes(railwayMcpHost)) {
        out.push({ source, ...railwayMcpFinding })
      } else if (
        item.yaml === true ||
        dedicatedMcpFiles.has(basename(item.path)) ||
        /"(?:mcpServers|mcp)"\s*:/.test(stripped) ||
        /\b(?:mcp-remote|mcp-proxy|supergateway)\b/.test(stripped)
      ) {
        out.push({ source, ...unparseableMcpNote })
      }
      continue
    }
    if (item.secrets === true) {
      for (const [name, value] of Object.entries(parsed.value)) {
        const what = typeof value === "string" ? realToken(name, value) : undefined
        if (what !== undefined) out.push({ source, name: printableName(name), what, fix: mcpEnvFix })
      }
      continue
    }
    if (item.isPluginManifest === true && item.pluginRoot !== undefined) {
      const root = resolve(item.pluginRoot)
      for (const rel of strings(parsed.value["mcpServers"])) {
        const target = resolve(root, rel.trim())
        if (target.startsWith(root + sep)) queue.push({ path: target, allowTopServers: true, allowPluginTopMap: true, inPlugin: true })
      }
    }
    const servers =
      item.bareServer === true && isDirectMcpServerObject(parsed.value)
        ? [{ path: [basename(item.path).replace(/\.json$/, "")], server: parsed.value }]
        : jsonMcpServers(parsed.value, item.allowTopServers, item.allowPluginTopMap, [], item.mapKeys ?? defaultMcpMapKeys, item.depth ?? 2)
    for (const { path: keys, server: rawServer } of servers) {
      const server = mcpServerFields(rawServer)
      const urlFields = ["url", "serverUrl", "httpUrl", "sseUrl"].flatMap((key) => strings(server[key]).map((url) => ({ key, url })))
      const words = mcpCommandArgv(server["command"], server["args"])
      const secrets: Array<Finding> = []
      const values: Array<string> = [...urlFields.map((u) => u.url), ...words]
      for (const { key, url } of urlFields) {
        const found = mcpSecretFinding(key, url)
        if (found !== undefined) secrets.push({ source, name: namePath([...keys, key]), ...found })
      }
      secrets.push(...mcpArgsFindings(source, keys, words))
      for (const mapKey of ["env", "environment", "headers", "httpHeaders"]) {
        const isHeader = mapKey === "headers" || mapKey === "httpHeaders"
        for (const [varName, rawValue] of Object.entries(record(server[mapKey]) ?? {})) {
          if (typeof rawValue !== "string") continue
          values.push(rawValue)
          const found = mcpSecretFinding(varName, rawValue, isHeader)
          if (found !== undefined) secrets.push({ source, name: namePath([...keys, mapKey, varName]), ...found })
        }
      }
      for (const leaf of stringLeaves({ oauth: server["oauth"], oauthClient: server["oauthClient"], apiKey: server["apiKey"], settings: server["settings"] })) {
        const found = mcpSecretFinding(leaf.path.at(-1) ?? "", leaf.value)
        if (found !== undefined) secrets.push({ source, name: namePath([...keys, ...leaf.path]), ...found })
      }
      const remote = mcpServerFinding(urlFields.map((u) => u.url), words, secrets.length === 0 && holdsPlaceholder(values))
      if (remote !== undefined) out.push({ source, name: namePath(keys), ...remote })
      out.push(...secrets)
    }
  }
  const codexConfigs = [
    join(machine.env["CODEX_HOME"] ?? join(machine.home, ".codex"), "config.toml"),
    ...wsDirs.map((d) => join(d, ".codex", "config.toml")),
  ]
  for (const codexPath of new Set(codexConfigs)) {
    out.push(...(yield* fromCodexMcp(codexPath)))
  }
  return out
})

const mcpOAuthTokenKey = /^(?:access_?token|refresh_?token|id_?token|client_?secret)$/i

const hasNonPlaceholderMcpToken = (value: unknown, path: ReadonlyArray<string> = []): ReadonlyArray<string> => {
  if (typeof value === "string") {
    const key = path.at(-1) ?? ""
    if (!mcpOAuthTokenKey.test(key)) return []
    const trimmed = value.trim()
    if (trimmed === "" || trimmed.startsWith("scro-") || trimmed.startsWith("cram-")) return []
    return [path.join(".")]
  }
  if (Array.isArray(value)) {
    return value.flatMap((item, i) => hasNonPlaceholderMcpToken(item, [...path, String(i)]))
  }
  const rec = record(value)
  if (rec === undefined) return []
  return Object.entries(rec).flatMap(([k, v]) => hasNonPlaceholderMcpToken(v, [...path, k]))
}

/** The keys under which the harnesses' stores name a login's MCP server: Claude Code and opencode, Codex, Gemini CLI. */
const mcpLoginUrlKeys = ["serverUrl", "server_url", "mcpServerUrl"]

/** A login of a readable MCP OAuth store: the server's name, and its URL when the store holds one. */
interface McpLogin {
  readonly name: string
  readonly url: string | undefined
}

/**
 * The logins in a store that hold a real token. An entry with its server's URL
 * is one login, and only an access or refresh token makes it one: a harness
 * may keep the OAuth client it registered after a logout.
 */
const mcpLogins = (value: unknown, path: ReadonlyArray<string> = []): ReadonlyArray<McpLogin> => {
  if (Array.isArray(value)) return value.flatMap((item, i) => mcpLogins(item, [...path, String(i)]))
  const rec = record(value)
  if (rec === undefined) return hasNonPlaceholderMcpToken(value, path).map((name) => ({ name, url: undefined }))
  const url = mcpLoginUrlKeys.map((k) => rec[k]).find((v): v is string => typeof v === "string" && v.trim() !== "")
  if (url === undefined) return Object.entries(rec).flatMap(([k, v]) => mcpLogins(v, [...path, k]))
  if (!hasNonPlaceholderMcpToken(rec).some((hit) => /(?:access|refresh)_?token$/i.test(hit))) return []
  const named = [rec["serverName"], rec["server_name"]].find((v) => typeof v === "string")
  return [{ name: named ?? path.at(-1) ?? "", url }]
}

/** How a harness drops one stored MCP login. */
interface McpLogout {
  /** The command that takes the server's name, or none when the harness has no such command. */
  readonly command?: string
  /** Whether `scro mcp adopt` routes this harness's servers through scro. */
  readonly adopts: boolean
}

const claudeLogout: McpLogout = { command: "claude mcp logout", adopts: true }
const codexLogout: McpLogout = { command: "codex mcp logout", adopts: true }
const opencodeLogout: McpLogout = { command: "opencode mcp logout", adopts: false }

/** The harnesses' logout commands take only a server in the config, and find its login by its name and URL. */
const restoreMcpServer = "If the config no longer has the server, first add it back with the same name and URL."

/** A server's name that a shell takes as one word; Claude Code names a plugin's server `plugin:<plugin>:<server>`. */
const isMcpServerName = (name: string) => /^[A-Za-z0-9_][A-Za-z0-9_.:@/-]{0,127}$/.test(name) && realToken("NAME", name) === undefined

/** A stored MCP login by its server's host: a bypass for a service scro gates or an unidentifiable server, a note for any other, nothing for a server on this machine. */
const mcpLoginFinding = (source: string, name: string, url: string, logout: McpLogout): Finding | undefined => {
  const target = classifyMcpUrl(url)
  if (target?._tag === "Loopback") return undefined
  const host = target?._tag === "Remote" && target.target._tag === "Host" ? target.target.host : undefined
  const service = host === undefined ? undefined : host === railwayMcpHost ? "Railway" : gatedMcpService(host)
  const known = isMcpServerName(name)
  const step = logout.command === undefined ? "Sign out of the MCP server" : `Run ${logout.command} ${known ? name : "with the server's name"}`
  const restore = logout.command === undefined ? "" : ` ${restoreMcpServer}`
  const at = { source, ...(name === "" ? {} : { name: known ? name : "(unnamed)" }) }
  if (host === undefined) {
    return {
      ...at,
      what: "a stored MCP login whose server host could not be identified",
      fix: `${step}.${restore}`,
    }
  }
  if (service !== undefined) {
    return {
      ...at,
      what: `a stored MCP login for ${host}, which reaches ${service} without scro`,
      fix: `${step}.${restore} ${service}'s CLI and API reach ${service} through scro.`,
    }
  }
  return {
    ...at,
    what: `a stored MCP login for ${host}`,
    fix: `scro gates none of its requests. ${step}${logout.adopts ? ", then re-connect through scro mcp adopt," : ""} if it reaches an account you want scro to gate.${restore}`,
    note: true,
  }
}

/** Runs `use` on the regular file at `path`, read by position, or `undefined` when it cannot be read. */
const withByteSource = <A>(path: string, use: (source: ByteSource) => A): A | undefined => {
  let fd: number | undefined
  try {
    const opened = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK)
    fd = opened
    const st = fstatSync(opened)
    if (!st.isFile()) return undefined
    return use({
      size: st.size,
      read: (offset, length) => {
        const out = new Uint8Array(length)
        return out.subarray(0, readSync(opened, out, 0, length, offset))
      },
    })
  } catch {
    return undefined
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

/** opencode's data folder (anomalyco/opencode `packages/util/src/global.ts`). */
const opencodeData = (machine: Paths) => {
  const data = machine.env["XDG_DATA_HOME"]
  return join(data === undefined || data === "" ? join(machine.home, ".local", "share") : data, "opencode")
}

/**
 * The servers of opencode 2's MCP logins: rows of its database's `credential`
 * table whose JSON value names the server in `metadata.serverUrl`
 * (anomalyco/opencode `packages/core/src/mcp/oauth.ts`). Its newest rows may
 * be in the write-ahead log only. A row holds no server name.
 */
const opencodeDbLoginUrls = (path: string): ReadonlyArray<string> => {
  const read = (wal: ByteSource | undefined) => withByteSource(path, (file) => tableTexts(file, wal, "credential"))
  const texts = withByteSource(`${path}-wal`, read) ?? read(undefined) ?? []
  return texts.flat().flatMap((column) => {
    const value = Option.getOrUndefined(jsonObject(column))
    const url = record(value?.["metadata"])?.["serverUrl"]
    const real = [value?.["access"], value?.["refresh"]].some((t) => typeof t === "string" && t.trim() !== "" && !isPlaceholder(t))
    return value?.["type"] === "oauth" && typeof url === "string" && real ? [url] : []
  })
}

/**
 * Checks readable MCP OAuth token stores for non-placeholder tokens, by their
 * server's host, and reports presence notes (attributes only, never payloads)
 * for Pax encrypted bundles and macOS Keychain MCP credential items.
 */
const fromMcpTokenStores = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const xdg = configHome(machine)
  const out: Array<Finding> = []
  const claudeDir = machine.env["CLAUDE_CONFIG_DIR"]
  const codexHome = machine.env["CODEX_HOME"] ?? join(machine.home, ".codex")
  const signOut: McpLogout = { adopts: false }
  const readableStores: ReadonlyArray<{ readonly path: string; readonly logout: McpLogout; readonly scopeKeys?: ReadonlyArray<string> }> = [
    { path: join(machine.home, ".claude", ".credentials.json"), logout: claudeLogout, scopeKeys: ["mcpOAuth"] },
    ...(claudeDir === undefined || claudeDir === ""
      ? []
      : [{ path: join(claudeDir, ".credentials.json"), logout: claudeLogout, scopeKeys: ["mcpOAuth"] }]),
    // Codex keys the file by server at its top level (openai/codex `codex-rs/rmcp-client/src/oauth.rs` `FallbackFile`).
    { path: join(codexHome, ".credentials.json"), logout: codexLogout },
    { path: join(machine.home, ".codex", ".credentials.json"), logout: codexLogout },
    // opencode 1 (anomalyco/opencode v1.19.6 `packages/opencode/src/mcp/auth.ts`).
    { path: join(opencodeData(machine), "mcp-auth.json"), logout: opencodeLogout },
    { path: join(machine.home, ".gemini", "mcp-oauth-tokens-v2.json"), logout: signOut },
    { path: join(machine.home, ".gemini", "config", "mcp-oauth-tokens-v2.json"), logout: signOut },
    { path: join(xdg, "antigravity", "mcp-oauth-tokens-v2.json"), logout: signOut },
  ]

  const seenPaths = new Set<string>()
  for (const store of readableStores) {
    if (seenPaths.has(store.path)) continue
    seenPaths.add(store.path)
    const bytes = yield* readCheckedBytes(store.path, machine.home, out, maxMcpConfigBytes)
    if (bytes === undefined) continue
    const raw = text(bytes)
    bytes.fill(0)
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      continue
    }
    const source = displayPath(store.path, machine.home)
    const rec = record(parsed)
    const roots = store.scopeKeys === undefined ? [{ key: "", value: parsed }] : store.scopeKeys.map((key) => ({ key, value: rec?.[key] }))
    for (const root of roots) {
      for (const login of mcpLogins(root.value, root.key === "" ? [] : [root.key])) {
        if (login.url !== undefined) {
          const finding = mcpLoginFinding(source, login.name, login.url, store.logout)
          if (finding !== undefined) out.push(finding)
          continue
        }
        const command = store.logout.command
        out.push({
          source,
          name: printableName(login.name),
          what: "a non-placeholder MCP OAuth token",
          fix:
            command === undefined
              ? "Sign out of the MCP server or run scro mcp adopt."
              : `Run ${command} for the server${store.logout.adopts ? ", then re-connect through scro mcp adopt" : ""}.`,
        })
      }
    }
  }

  const opencodeDbEnv = machine.env["OPENCODE_DB"]
  const opencodeDb = resolve(opencodeData(machine), opencodeDbEnv === undefined || opencodeDbEnv === "" ? "opencode.db" : opencodeDbEnv)
  for (const url of yield* Effect.sync(() => opencodeDbLoginUrls(opencodeDb))) {
    const finding = mcpLoginFinding(displayPath(opencodeDb, machine.home), "", url, opencodeLogout)
    if (finding !== undefined) out.push(finding)
  }

  // Encrypted Pax MCP credential bundles: report file presence only, never payload.
  const paxDirs = new Set([join(machine.home, ".config", "pydantic-ai-pax"), join(xdg, "pydantic-ai-pax")])
  for (const dir of paxDirs) {
    const names = yield* Effect.tryPromise(() => readdir(dir)).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
    for (const name of [...names].sort()) {
      if (name.startsWith("credentials-mcp-") && name.endsWith(".enc")) {
        out.push({
          source: displayPath(join(dir, name), machine.home),
          what: "an encrypted Pax MCP credential store",
          fix: "Run /mcp auth logout in Pax or migrate the server with scro mcp adopt.",
          note: true,
        })
      }
    }
  }

  // macOS Keychain MCP credential items: check attributes only (no -w secret dump).
  const security = yield* securityTool
  if (security !== undefined) {
    const keychainServices: ReadonlyArray<{ readonly service: string; readonly fix: string }> = [
      { service: "Claude Code-credentials", fix: `Run /mcp in Claude Code to check its MCP logins, and disconnect each one that reaches a service scro gates. ${restoreMcpServer}` },
      { service: "Codex MCP Credentials", fix: `Run codex mcp list to check them, and codex mcp logout for each one that reaches a service scro gates. ${restoreMcpServer}` },
    ]
    for (const item of keychainServices) {
      const found = yield* runSecurity(security, machine.home, ["find-generic-password", "-s", item.service])
      if (found?.code === 0) {
        const keychain = /^keychain: "(.+)"$/m.exec(found.stdout)?.[1]
        out.push({
          source: keychain === undefined ? "a keychain" : displayPath(keychain, machine.home),
          name: item.service,
          what: "a keychain item that may hold MCP logins, which scro doctor cannot inspect",
          fix: item.fix,
          note: true,
        })
      }
    }
  }

  return out
})

/**
 * Points each login that `scro key import` moves for a package registry's
 * client at the import, and leaves the fix of any other.
 */
const withRegistryImport = (source: CredentialSource, findings: ReadonlyArray<Finding>) =>
  Effect.gen(function* () {
    const at = (src: string, line: number | undefined) => `${src}:${line}`
    const imported = new Set<string>()
    const found = yield* source.discover({ paths: [] })
    for (const c of found.candidates) imported.add(at(c.source, c.place.line))
    wipe(found)
    return findings.map((f): Finding =>
      imported.has(at(f.source, f.line))
        ? { ...f, fix: `scro key import --source ${source.id} moves it into the vault and leaves a placeholder.` }
        : f,
    )
  })

/** Zeroes every candidate's value once the findings are made. */
const wipe = (d: Discovery) => {
  for (const c of d.candidates) c.value.fill(0)
}

const isValue = (c: Candidate) => c.place._tag !== "Setting"

/** The `.env` files here and the AWS profiles, as `scro import` reads them, and gh's login. */
const fromImportSources = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const out: Array<Finding> = []
  const dotenv = yield* dotenvSource.discover({ paths: [] })
  for (const c of dotenv.candidates) {
    const what = realToken(c.name, text(c.value))
    const line = c.place._tag === "FileValue" ? c.place.line : undefined
    if (what === undefined) continue
    const found = knownFinding(c.name, what) ?? { what, fix: "scro key import moves it into the vault and leaves a placeholder." }
    out.push({ source: c.source, name: c.name, ...(line === undefined ? {} : { line }), ...found })
  }
  wipe(dotenv)
  const aws = yield* awsSource.discover({ paths: [] })
  for (const c of aws.candidates.filter(isValue)) {
    if (isPlaceholder(text(c.value))) continue
    const line = c.place._tag === "FileValue" ? c.place.line : undefined
    out.push({ source: c.source, name: c.name, ...(line === undefined ? {} : { line }), what: "an AWS key", fix: "scro key import --source aws moves it into the vault and leaves a placeholder." })
  }
  for (const l of aws.leftBehind ?? []) {
    out.push({ source: l.source, ...(l.name === undefined ? {} : { name: l.name }), what: l.reason, fix: "scro key import does not seal it: remove it." })
  }
  wipe(aws)
  const gh = (yield* ghSource.discover({ paths: [] })).leftBehind ?? []
  const logout = gh.length > 0 ? yield* ghLogoutForEnv(machine.env) : ""
  for (const l of gh) {
    out.push({
      source: l.source,
      ...(l.name === undefined ? {} : { name: l.name }),
      what: "a GitHub token gh holds for github.com",
      fix: `If the agents need GitHub, first store a new fine-grained token in the vault. Then run ${logout}.`,
    })
  }
  return { findings: out, ghFound: gh.length > 0 }
})

export const scroDirNotes = (
  home: string,
  groupDatabase?: GroupDatabase,
  checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>,
) =>
  Effect.tryPromise(async (): Promise<ReadonlyArray<Finding>> => {
    const dir = join(home, ".config", "scro")
    const info = await stat(dir)
    if (!info.isDirectory()) return []
    const uid = process.geteuid?.()
    if (
      !(await isDirectoryWritableByOthers(info, uid, dir, {
        checkPrivateGroup: createPrivateGroupChecker(groupDatabase),
        ...(checkNoLinuxAcl === undefined ? {} : { checkNoLinuxAcl }),
      }))
    ) {
      return []
    }
    return [{
      source: "~/.config/scro",
      what: "the scro config directory grants write permission to the group or other users",
      fix: "Move ~/.config/scro aside and reconnect with scro setup env --connect and a fresh vault setup line. For a forwarded machine, run scro setup forwarder again.",
      note: true,
    }]
  }).pipe(Effect.orElseSucceed(() => []))

/** A `credential.helper` git reads, in git's order: system, global, repo, then the environment's pairs. */
interface GitCredentialHelper {
  /** The URL of `[credential "URL"]`, or none for `[credential]`. */
  readonly url: string | undefined
  readonly value: string
  readonly source: string
  readonly line: number
  /** The variable that holds it, for a pair in the environment. */
  readonly variable?: string | undefined
}

/** An `HTTPS_PROXY` URL whose password is a machine token or a forwarder secret, as git reads it. */
interface ProxyUrl {
  readonly protocol: string
  readonly hostname: string
  readonly port: string
  /** The port written in the URL, including an explicit default port. */
  readonly explicitPort: string
  /** The URL's user as written: the machine name, then `+label` under `scro run --label`. */
  readonly user: string
  /** The machine name. */
  readonly machine: string
  readonly secret: ProxySecret
  /** The env file that sets it, as the person writes its path. */
  readonly envFile: string | undefined
  /** Whether that env file holds `gitCredentialLines`, which leave git no credential helper for the proxy's URL. */
  readonly gitLines: boolean
}

type ProxySecret = "machine token" | "forwarder secret"

const revokeSyncedToken = (secret: ProxySecret): string =>
  secret === "machine token" ? " If the helper synced it elsewhere, replace and revoke this machine token on the vault page." : ""

const defaultPort = (protocol: string) => (protocol === "https:" ? "443" : "80")

const explicitPortOf = (authorityAndPath: string) =>
  /:([0-9]+)$/.exec(authorityAndPath.split(/[/?#]/, 1)[0] ?? "")?.[1] ?? ""

/** What a proxy password is: a machine token, a forwarder secret, or neither. */
const proxySecretOf = (password: string): ProxySecret | undefined =>
  password.startsWith("scro_") ? "machine token" : password.startsWith("scrofw_") ? "forwarder secret" : undefined

const proxyUrlFrom = (raw: string, envFile: string | undefined, gitLines: boolean): ProxyUrl | undefined => {
  const url = URL.parse(raw.trim())
  if (url === null || (url.protocol !== "https:" && url.protocol !== "http:")) return undefined
  const secret = proxySecretOf(url.password)
  if (secret === undefined) return undefined
  const port = url.port === "" ? defaultPort(url.protocol) : url.port
  const explicitPort = explicitPortOf(raw.trim().slice(url.protocol.length + 2))
  return { protocol: url.protocol, hostname: url.hostname.toLowerCase(), port, explicitPort, user: url.username, machine: url.username.split("+")[0] ?? "", secret, envFile, gitLines }
}

const maxEnvFileBytes = 64 * 1024

/** The proxy URLs of the env files in `~/.config/scro`, then the environment's that no env file sets. */
const proxyUrls = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const dir = join(machine.home, ".config", "scro")
  const names = yield* Effect.tryPromise(() => readdir(dir)).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
  const out: Array<ProxyUrl> = []
  const seen = new Set<string>()
  const add = (proxy: ProxyUrl | undefined) => {
    const key = proxy === undefined ? "" : `${proxy.protocol}//${proxy.user}@${proxy.hostname}:${proxy.explicitPort}`
    if (proxy === undefined || seen.has(key)) return
    seen.add(key)
    out.push(proxy)
  }
  for (const name of [...names].sort()) {
    if (name !== "env" && !name.startsWith("env.")) continue
    const path = join(dir, name)
    const read = yield* Effect.result(safeReadBytes(path, maxEnvFileBytes))
    if (read._tag !== "Success") continue
    const body = text(read.success)
    read.success.fill(0)
    const proxy = proxyUrlOf(body)
    if (proxy !== undefined) add(proxyUrlFrom(proxy, displayPath(path, machine.home), body.split("\n").includes(gitCredentialLines[1] ?? "")))
  }
  // git reads https_proxy over HTTPS_PROXY.
  for (const name of ["https_proxy", "HTTPS_PROXY"]) {
    const value = machine.env[name]
    if (value !== undefined && value !== "") {
      add(proxyUrlFrom(value, undefined, false))
      break
    }
  }
  return out
})

/**
 * Whether `[credential "URL"]` applies to the proxy's URL, as git matches it:
 * the user when it names one, the host with `*` for one label, and no path past
 * `/`. Git normalizes default ports only when the section has a scheme.
 */
const credentialUrlApplies = (raw: string, proxy: ProxyUrl): boolean => {
  const trimmed = raw.trim()
  const schemed = trimmed.includes("://")
  const url = URL.parse(schemed ? trimmed : `${proxy.protocol}//${trimmed}`)
  if (url === null || (schemed && url.protocol !== proxy.protocol)) return false
  if (url.username !== "" && url.username !== proxy.user) return false
  const samePort = schemed
    ? (url.port || defaultPort(url.protocol)) === proxy.port
    : explicitPortOf(trimmed) === proxy.explicitPort
  if (!samePort) return false
  if (url.pathname !== "/" && url.pathname !== "") return false
  const want = url.hostname.toLowerCase().split(".")
  const have = proxy.hostname.split(".")
  return want.length === have.length && want.every((label, i) => label === "*" || label === have[i])
}

/** The helpers git runs for the proxy's URL: each that applies, in order, an empty one clearing those before it. */
const helpersFor = (helpers: ReadonlyArray<GitCredentialHelper>, proxy: ProxyUrl): ReadonlyArray<GitCredentialHelper> =>
  helpers.reduce<ReadonlyArray<GitCredentialHelper>>(
    (list, h) => (h.url !== undefined && !credentialUrlApplies(h.url, proxy) ? list : h.value === "" ? [] : [...list, h]),
    [],
  )

/** A `https://user:secret@host` line of git's credential store whose password is a machine token or a forwarder secret. */
const gitCredentialProxyLine = (line: string): { readonly host: string; readonly secret: ProxySecret } | undefined => {
  const url = URL.parse(line.trim())
  const secret = url === null ? undefined : proxySecretOf(url.password)
  return url === null || secret === undefined ? undefined : { host: url.host, secret }
}

type SecurityRun = { readonly code: number; readonly stdout: string }

/** Runs macOS's `security` with `args`; `undefined` when it is not there. It reads attributes only: no command here reads a secret. */
const runSecurity = (path: string, home: string, args: ReadonlyArray<string>) =>
  Effect.callback<SecurityRun | undefined>((resume) => {
    const child = execFile(
      path,
      [...args],
      { env: { PATH: "/usr/bin:/bin", HOME: home }, timeout: 10_000, maxBuffer: 4 * 1024 * 1024, encoding: "utf8" },
      (error, stdout) => {
        if (error !== null && "code" in error && error.code === "ENOENT") resume(Effect.succeed(undefined))
        else resume(Effect.succeed({ code: error === null ? 0 : typeof error.code === "number" ? error.code : 1, stdout }))
      },
    )
    child.stdin?.end()
  })

/** macOS's `security`, under the machine's root, when it is a runnable file. */
const securityTool = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const path = join(dirname(machine.etc), "usr", "bin", "security")
  const runnable = yield* Effect.tryPromise(async () => {
    await access(path, constants.X_OK)
    return (await stat(path)).isFile()
  }).pipe(Effect.orElseSucceed(() => false))
  return runnable ? path : undefined
})

/** A session account for an already validated machine name. */
const isLabeledProxyAccount = (account: string, machine: string) =>
  account.startsWith(`${machine}+`) && sessionLabelShape.test(account.slice(machine.length + 1))

const proxyHelperFix = (proxy: ProxyUrl) => {
  let update = "Load scro's env file where HTTPS_PROXY is set, or run Git through scro run."
  if (proxy.envFile !== undefined) {
    update = storedAgentIdShape.test(proxy.machine)
      ? `Run scro run --agent ${proxy.machine} -- scro setup env.`
      : "Reconnect this machine with scro setup env --connect."
  }
  return `${update} The env file clears earlier Git credential helpers that match this proxy URL.`
}

/**
 * Where git keeps or may keep a copy of the machine token or forwarder
 * secret in a proxy URL (`gitCredentialLines`): a line of git's credential
 * store, a keychain item for the proxy's host, port, scheme and machine
 * name, found by its attributes only, and a credential helper git runs for
 * the proxy's URL. Each is a note: the copy reaches only scro.
 */
const fromProxyPasswords = (helpers: ReadonlyArray<GitCredentialHelper>) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const out: Array<Finding> = []
    for (const path of [join(machine.home, ".git-credentials"), join(configHome(machine), "git", "credentials")]) {
      for (const line of yield* readCheckedLines(path, machine.home, out)) {
        const found = gitCredentialProxyLine(line.text)
        if (found !== undefined) {
          out.push({
            source: displayPath(path, machine.home),
            name: found.host,
            line: line.number,
            what: `a copy of the ${found.secret}`,
            fix: `Delete the line.${revokeSyncedToken(found.secret)}`,
            note: true,
          })
        }
      }
    }
    const security = yield* securityTool
    for (const proxy of yield* proxyUrls) {
      const running = proxy.gitLines ? [] : helpersFor(helpers, proxy)
      const first = running[0]
      if (first !== undefined) {
        out.push({
          source: first.source,
          name: first.variable ?? "credential.helper",
          ...(first.source === "environment" ? {} : { line: first.line }),
          what: `a credential helper git runs for the ${proxy.secret} in ${proxy.envFile ?? "HTTPS_PROXY"}`,
          fix: proxyHelperFix(proxy),
          note: true,
        })
      }
      if (security === undefined || !storedAgentIdShape.test(proxy.machine)) continue
      const scheme = proxy.protocol === "https:" ? "htps" : "http"
      const item = ["-s", proxy.hostname, "-P", proxy.port, "-r", scheme]
      const items = new Map<string, string>()
      const accounts = isLabeledProxyAccount(proxy.user, proxy.machine) ? [proxy.machine, proxy.user] : [proxy.machine]
      for (const account of accounts) {
        const exact = yield* runSecurity(security, machine.home, ["find-internet-password", "-a", account, ...item])
        if (exact?.code === 0) items.set(account, exact.stdout)
      }
      // security returns just the first tuple match, so this can find only one older label.
      const firstMatch = yield* runSecurity(security, machine.home, ["find-internet-password", ...item])
      const account = firstMatch?.code === 0 ? /^\s*"acct"<blob>="(.*)"$/m.exec(firstMatch.stdout)?.[1] : undefined
      if (firstMatch !== undefined && account !== undefined && isLabeledProxyAccount(account, proxy.machine) && !items.has(account)) {
        items.set(account, firstMatch.stdout)
      }
      for (const [name, stdout] of items) {
        const keychain = /^keychain: "(.+)"$/m.exec(stdout)?.[1]
        out.push({
          source: keychain === undefined ? "a keychain" : displayPath(keychain, machine.home),
          name: `${name}@${proxy.hostname}:${proxy.port}`,
          what: `a keychain item that may hold a copy of the ${proxy.secret}`,
          fix: `Verify the item belongs to scro in Keychain Access before deleting it with security delete-internet-password -a ${shellArg(name)} -s ${shellArg(proxy.hostname)} -P ${proxy.port} -r ${scheme}.${revokeSyncedToken(proxy.secret)}`,
          note: true,
        })
      }
    }
    return out
  })

/** The subjects proxy CAs have had, organization and common name (`keys/test-ca.ts`). */
const proxyCaSubjects: ReadonlyArray<{ readonly o: string; readonly cn: string }> = [
  { o: "scro", cn: "scro CA" },
  { o: "cram", cn: "cram CA" },
  { o: "egress-broker", cn: "egress-broker CA" },
  { o: "egress-broker", cn: "Egress  Broker CA" },
]

/** Whether `cert` has a subject a proxy CA has had. */
const isProxyCa = (cert: X509Certificate) => {
  const parts = cert.subject.split("\n")
  return cert.ca && proxyCaSubjects.some((s) => parts.includes(`O=${s.o}`) && parts.includes(`CN=${s.cn}`))
}

/** A certificate's common name, as a proxy CA has it. */
const caName = (cert: X509Certificate) => cert.subject.split("\n").find((p) => p.startsWith("CN="))?.slice(3) ?? "the proxy CA"

const caFingerprint = (cert: X509Certificate) => cert.fingerprint256.replace(/:/g, "")

/** The certificates in a PEM file, skipping any block that does not parse. */
const pemCertificates = (body: string): ReadonlyArray<X509Certificate> => {
  const out: Array<X509Certificate> = []
  const begin = "-----BEGIN CERTIFICATE-----"
  const end = "-----END CERTIFICATE-----"
  let at = body.indexOf(begin)
  while (at >= 0) {
    const stop = body.indexOf(end, at)
    if (stop < 0) break
    try {
      out.push(new X509Certificate(body.slice(at, stop + end.length)))
    } catch {
      // not a certificate
    }
    at = body.indexOf(begin, stop)
  }
  return out
}

const caFix = "Load scro's env file to supply the proxy CA to clients that read its CA settings. For an app whose API base URL you can set, run scro setup gateway."

/** Linux trust stores: the local roots and the bundle their updater builds. */
const trustStores: ReadonlyArray<{
  readonly dir: (root: string, etc: string) => string
  readonly bundle: string
  readonly bundleTarget?: string
  readonly rebuild: string
  readonly extension?: string
}> = [
  { dir: (root) => join(root, "usr", "local", "share", "ca-certificates"), bundle: "ssl/certs/ca-certificates.crt", rebuild: "sudo update-ca-certificates", extension: ".crt" },
  { dir: (_root, etc) => join(etc, "pki", "ca-trust", "source", "anchors"), bundle: "pki/tls/certs/ca-bundle.crt", bundleTarget: "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", rebuild: "sudo update-ca-trust" },
  { dir: (_root, etc) => join(etc, "ca-certificates", "trust-source", "anchors"), bundle: "ca-certificates/extracted/tls-ca-bundle.pem", rebuild: "sudo update-ca-trust" },
  { dir: (_root, etc) => join(etc, "pki", "trust", "anchors"), bundle: "ssl/ca-bundle.pem", bundleTarget: "var/lib/ca-certificates/ca-bundle.pem", rebuild: "sudo update-ca-certificates" },
]

const maxAnchorFiles = 256

/**
 * Certificates in a keychain or Linux trust store that match a proxy CA name.
 * Advise removal only for the certificate that matches the current CA by SHA-256.
 */
const fromProxyCa = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const out: Array<Finding> = []
  const root = dirname(machine.etc)
  const caRead = yield* Effect.result(safeReadBytes(join(machine.home, ".config", "scro", "ca.pem"), maxEnvFileBytes))
  const current = caRead._tag === "Success" ? pemCertificates(text(caRead.success))[0] : undefined
  const currentHash = current === undefined ? undefined : caFingerprint(current)
  const report = (path: string, name: string, hash: string, remove?: string) => {
    const verified = currentHash === hash
    const identity = remove === undefined ? "a stored copy of the proxy CA" : "the proxy CA"
    const cleanup = remove === undefined ? "Check whether any app uses this copy." : `${remove} ${caFix}`
    out.push({
      source: displayPath(path, machine.home),
      name,
      what: verified ? identity : "a certificate that may be a proxy CA",
      fix: verified ? cleanup : `Compare its fingerprint (SHA-256: ${hash}) with your proxy CA.`,
      note: true,
    })
  }

  const security = yield* securityTool
  if (security !== undefined) {
    const keychains = [join(machine.home, "Library", "Keychains", "login.keychain-db"), join(root, "Library", "Keychains", "System.keychain")]
    for (const keychain of keychains) {
      const seen = new Set<string>()
      for (const { cn } of proxyCaSubjects) {
        const ran = yield* runSecurity(security, machine.home, ["find-certificate", "-a", "-c", cn, "-Z", keychain])
        if (ran?.code !== 0) continue
        for (const block of ran.stdout.split(/^(?=SHA-256 hash: )/m)) {
          const hash = /^SHA-256 hash: ([0-9A-F]{64})$/m.exec(block)?.[1]
          if (hash === undefined || seen.has(hash) || !block.split("\n").some((l) => l.trim() === `"labl"<blob>="${cn}"`)) continue
          seen.add(hash)
          report(keychain, cn, hash, `Remove it in Keychain Access (SHA-256: ${hash}).`)
        }
      }
    }
  }

  for (const store of trustStores) {
    const bundle = join(machine.etc, store.bundle)
    const target = store.bundleTarget === undefined ? bundle : join(root, store.bundleTarget)
    const bundles: Array<{ path: string; resolved: string | undefined; certs: ReadonlyArray<X509Certificate> }> = []
    const seen = new Set<string>()
    for (const path of new Set([target, bundle])) {
      const read = yield* Effect.result(safeReadBytes(path))
      if (read._tag !== "Success") continue
      const resolved = yield* Effect.tryPromise(() => realpath(path)).pipe(Effect.orElseSucceed(() => undefined))
      if (resolved !== undefined) {
        if (seen.has(resolved)) continue
        seen.add(resolved)
      }
      bundles.push({ path, resolved, certs: pemCertificates(text(read.success)).filter(isProxyCa) })
    }
    // A separate compatibility file can outlive the bundle the updater builds.
    const storeBundle = bundles.find((b) => b.resolved === target) ?? bundles.find((b) => b.resolved === bundle)
    const installed = new Set(storeBundle?.certs.map(caFingerprint))
    const anchored = new Set<string>()
    const dir = store.dir(root, machine.etc)
    const files = yield* Effect.tryPromise(() => readdir(dir, { recursive: true })).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
    for (const file of files.slice(0, maxAnchorFiles)) {
      const path = join(dir, file)
      const read = yield* Effect.result(safeReadBytes(path, maxEnvFileBytes))
      if (read._tag !== "Success") continue
      const certs = pemCertificates(text(read.success))
      for (const cert of certs.filter(isProxyCa)) {
        const hash = caFingerprint(cert)
        if (!installed.has(hash) || (store.extension !== undefined && !file.endsWith(store.extension))) {
          report(path, caName(cert), hash)
          continue
        }
        anchored.add(hash)
        const remove = certs.length === 1 ? "Delete the file" : "Remove this certificate from the file"
        report(path, caName(cert), hash, `${remove}, then run ${store.rebuild}.`)
      }
    }
    for (const found of bundles) {
      const cleanup = found === storeBundle ? "Remove it from the trust store this file is built from, then rebuild the file." : undefined
      for (const cert of found.certs) {
        const hash = caFingerprint(cert)
        if (found === storeBundle && anchored.has(hash)) continue
        report(found.path, caName(cert), hash, cleanup)
      }
    }
  }
  return out
})

const confinementNotes = (machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }) =>
  Effect.promise(async (): Promise<ReadonlyArray<Finding>> => {
    try {
      const cfg = await readConfinementConfig(machine.home)
      if (cfg.mode !== "sandbox") return []

      const problems: Array<string> = []
      const caPath = join(machine.home, ".config", "scro", "ca.pem")
      const caStat = await stat(caPath).catch(() => undefined)
      if (caStat === undefined || !caStat.isFile() || caStat.size === 0) {
        problems.push("~/.config/scro/ca.pem is missing or empty")
      }

      const envPath = await Effect.runPromise(envFileOf(machine))
      const envText = await Effect.runPromise(readEnvFile(envPath))
      const fileProxy = envText === undefined ? undefined : proxyUrlOf(envText)
      const endpoint = parseForwarderProxyUrl(fileProxy)
      if (endpoint === undefined) {
        problems.push(`${displayPath(envPath, machine.home)} does not use a forwarder URL (bearer tokens are not supported)`)
      } else {
        const statusPath = defaultForwarderPaths(process.platform).statusPath
        const status = await Effect.runPromise(readForwarderStatus(statusPath))
        if (status !== undefined) {
          const hasKeyTier =
            status.key_tiers !== undefined &&
            Object.entries(status.key_tiers).some(
              ([agent, tier]) => agent.toLowerCase() === endpoint.agentId && tier.length > 0,
            )
          if (!hasKeyTier) {
            problems.push(`forwarder status.json records no key_tiers entry for machine ${endpoint.agentId}`)
          }
        }
      }

      if (process.platform === "darwin") {
        const ok = await access(SEATBELT_BINARY, constants.X_OK)
          .then(() => stat(SEATBELT_BINARY).then((s) => s.isFile(), () => false))
          .catch(() => false)
        if (!ok) problems.push(`${SEATBELT_BINARY} is missing or not executable`)
      } else if (process.platform === "linux") {
        const bwrap = await resolveBwrapBinary()
        if (bwrap === undefined) problems.push("root-owned bubblewrap (bwrap) was not found at /usr/bin/bwrap or /bin/bwrap")
      } else {
        problems.push(`platform ${process.platform} is not supported for local confinement`)
      }

      if (problems.length === 0) return []
      return [
        {
          source: "~/.config/scro/confinement.json",
          what: `saved confinement mode is sandbox, but passive checks failed (${problems.join("; ")})`,
          fix: "Run scro forwarder confinement check to verify the host, or scro forwarder confinement set none to disable sandbox mode.",
          note: true,
        },
      ]
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      return [
        {
          source: "~/.config/scro/confinement.json",
          what: message.replace(/^scro:\s*/, "").replace(/\. Run scro forwarder confinement set none to reset it$/, ""),
          fix: "Run scro forwarder confinement set none to reset it.",
          note: true,
        },
      ]
    }
  })

export interface LaptopDoctorDeps {
  readonly platform?: string
  readonly paths?: LaptopPaths
  readonly runTmutil?: (dir: string) => Promise<{ readonly code: number; readonly stdout: string } | undefined>
  readonly resolveBwrap?: () => Promise<string | undefined>
  readonly checkSeatbelt?: () => Promise<boolean>
  readonly lstat?: (path: string) => Promise<Stats>
}

type LstatResult =
  | { readonly _tag: "Ok"; readonly stat: Stats }
  | { readonly _tag: "Missing" }
  | { readonly _tag: "Inaccessible" }
  | { readonly _tag: "Error"; readonly code: string }

const lstatClassified = async (path: string, lstatFn: (p: string) => Promise<Stats> = lstat): Promise<LstatResult> => {
  try {
    const st = await lstatFn(path)
    return { _tag: "Ok", stat: st }
  } catch (error) {
    const code = error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined
    if (code === "ENOENT" || code === "ENOTDIR") return { _tag: "Missing" }
    if (code === "EACCES" || code === "EPERM") return { _tag: "Inaccessible" }
    return { _tag: "Error", code: code ?? "unknown" }
  }
}

const runTmutilDefault = (dir: string): Promise<{ readonly code: number; readonly stdout: string } | undefined> =>
  new Promise((resolveRun) => {
    const child = execFile(
      "/usr/bin/tmutil",
      ["isexcluded", dir],
      { env: { PATH: "/usr/bin:/bin" }, timeout: 5_000, maxBuffer: 64 * 1024, encoding: "utf8" },
      (error, stdout) => {
        if (error !== null && "code" in error && error.code === "ENOENT") {
          resolveRun(undefined)
          return
        }
        const code = error === null ? 0 : typeof error.code === "number" ? error.code : 1
        resolveRun({ code, stdout })
      },
    )
    child.stdin?.end()
  })

const checkSeatbeltDefault = (): Promise<boolean> =>
  access(SEATBELT_BINARY, constants.X_OK)
    .then(() => stat(SEATBELT_BINARY).then((s) => s.isFile(), () => false))
    .catch(() => false)

/**
 * Passive checks for an installed laptop deployment (`sudo scro setup laptop`).
 * Never writes, never escalates, never reads `0600` secret files (such as
 * `laptop.json`, `laptop-seam.secret`, or TLS private keys), and returns no
 * notes when no laptop deployment is installed.
 */
export const laptopNotes = (
  _machine: { readonly home: string; readonly env: Readonly<Record<string, string>> },
  deps: LaptopDoctorDeps = {},
) =>
  Effect.promise(async (): Promise<ReadonlyArray<Finding>> => {
    const platform = deps.platform ?? process.platform
    const paths = deps.paths ?? defaultLaptopPaths(platform)
    const lstatFn = deps.lstat ?? lstat
    const [launchRes, proxyUnitRes, gateUnitRes] = await Promise.all([
      lstatClassified(paths.launchConfigPath, lstatFn),
      lstatClassified(paths.proxyServicePath, lstatFn),
      lstatClassified(paths.gateServicePath, lstatFn),
    ])
    const launchSt = launchRes._tag === "Ok" ? launchRes.stat : undefined
    if (
      launchRes._tag === "Missing" &&
      proxyUnitRes._tag === "Missing" &&
      gateUnitRes._tag === "Missing"
    ) {
      return []
    }

    const out: Array<Finding> = []
    const inaccessiblePrivatePaths: Array<string> = []
    const noteInaccessible = (path: string) => {
      if (!inaccessiblePrivatePaths.includes(path)) inaccessiblePrivatePaths.push(path)
    }
    const upgradeHint = "sudo scro setup laptop --upgrade --bundle <dir>"

    // Read non-secret 0644 laptop-launch.json (when present as a regular non-symlink file)
    // to determine deployment mode and verify ca_path.
    if (launchSt !== undefined && (launchSt.isSymbolicLink() || !launchSt.isFile())) {
      out.push({
        source: paths.launchConfigPath,
        what: launchSt.isSymbolicLink()
          ? "laptop-launch.json is a symlink (expected a regular file)"
          : "laptop-launch.json is not a regular file",
        fix: `Run ${upgradeHint} to regenerate laptop-launch.json.`,
        note: true,
      })
    }
    const launchConfig =
      launchSt !== undefined && !launchSt.isSymbolicLink() && launchSt.isFile()
        ? await readLaptopLaunchConfig(paths.launchConfigPath)
        : undefined
    if (launchSt !== undefined && !launchSt.isSymbolicLink() && launchSt.isFile() && launchConfig === undefined) {
      out.push({
        source: paths.launchConfigPath,
        what: "laptop-launch.json is malformed or unreadable",
        fix: `Run ${upgradeHint} to regenerate laptop-launch.json.`,
        note: true,
      })
    }
    if (launchConfig !== undefined) {
      const caRes = await lstatClassified(launchConfig.ca_path, lstatFn)
      if (caRes._tag === "Missing") {
        out.push({
          source: launchConfig.ca_path,
          what: "laptop deployment ca_path in laptop-launch.json does not exist",
          fix: `Start scro-proxy to generate ca.pem in ${paths.proxyDataDir}, or run ${upgradeHint}.`,
          note: true,
        })
      } else if (caRes._tag === "Inaccessible") {
        noteInaccessible(launchConfig.ca_path)
      } else if (caRes._tag === "Ok" && (caRes.stat.isSymbolicLink() || !caRes.stat.isFile())) {
        out.push({
          source: launchConfig.ca_path,
          what: caRes.stat.isSymbolicLink()
            ? "laptop deployment ca_path is a symlink (expected a regular file)"
            : "laptop deployment ca_path is not a regular file",
          fix: `Run ${upgradeHint} to point ca_path at a regular CA certificate file.`,
          note: true,
        })
      }
    }

    // 1. Expected directories must exist, be real non-symlink directories, and have exact mode 0700.
    const dirStats = new Map<string, Stats>()
    for (const dir of [paths.proxyDataDir, paths.gateDataDir, paths.runDir, paths.tlsDir]) {
      const res = await lstatClassified(dir, lstatFn)
      if (res._tag === "Missing") {
        out.push({
          source: dir,
          what: "laptop deployment directory is missing",
          fix: `Run ${upgradeHint} to recreate the missing directory with mode 0700.`,
          note: true,
        })
        continue
      }
      if (res._tag === "Inaccessible") {
        out.push({
          source: dir,
          what: "laptop deployment directory parent is inaccessible to the current user",
          fix: `Re-run sudo scro doctor to inspect permissions on ${dir}.`,
          note: true,
        })
        continue
      }
      if (res._tag === "Error") {
        out.push({
          source: dir,
          what: `could not inspect laptop deployment directory (${res.code})`,
          fix: `Re-run sudo scro doctor to inspect permissions on ${dir}.`,
          note: true,
        })
        continue
      }
      const st = res.stat
      if (st.isSymbolicLink() || !st.isDirectory()) {
        out.push({
          source: dir,
          what: st.isSymbolicLink()
            ? "laptop deployment directory path is a symlink (expected a real directory)"
            : "laptop deployment directory path is not a regular directory",
          fix: `Remove the unexpected entry and run ${upgradeHint}.`,
          note: true,
        })
        continue
      }
      dirStats.set(dir, st)
      const modeBits = st.mode & 0o7777
      if (modeBits !== 0o700) {
        const mode = modeBits.toString(8).padStart(4, "0")
        out.push({
          source: dir,
          what: `laptop deployment directory has mode ${mode} (expected 0700)`,
          fix: `Run ${upgradeHint} (or sudo chmod 0700 ${shellArg(dir)}).`,
          note: true,
        })
      }
    }

    // 2. Private 0600 files (metadata only via lstat; never read secret contents).
    const privateFileChecks: Array<readonly [string, string, boolean]> = [
      ["config", paths.configPath, true],
      ["seam secret", paths.seamSecretPath, true],
      ["vault TLS private key", paths.vaultTlsKeyPath, true],
      ["UI TLS private key", paths.uiTlsKeyPath, launchConfig?.mode === "two-domain"],
    ]
    for (const [label, filePath, required] of privateFileChecks) {
      if (launchConfig?.mode === "magicdns" && filePath === paths.uiTlsKeyPath) continue
      const res = await lstatClassified(filePath, lstatFn)
      if (res._tag === "Inaccessible") {
        noteInaccessible(filePath)
        continue
      }
      if (res._tag === "Missing") {
        if (required) {
          out.push({
            source: filePath,
            what: `laptop deployment ${label} file is missing`,
            fix: `Run ${upgradeHint} to restore ${label}.`,
            note: true,
          })
        }
        continue
      }
      if (res._tag === "Error") {
        out.push({
          source: filePath,
          what: `could not inspect laptop deployment ${label} file (${res.code})`,
          fix: `Re-run sudo scro doctor to inspect ${filePath}.`,
          note: true,
        })
        continue
      }
      const st = res.stat
      if (st.isSymbolicLink() || !st.isFile()) {
        out.push({
          source: filePath,
          what: st.isSymbolicLink()
            ? `laptop deployment ${label} file is a symlink (expected a regular file)`
            : `laptop deployment ${label} file is not a regular file`,
          fix: `Run ${upgradeHint} to replace it with a regular mode 0600 file.`,
          note: true,
        })
        continue
      }
      const modeBits = st.mode & 0o7777
      if (modeBits !== 0o600) {
        const mode = modeBits.toString(8).padStart(4, "0")
        out.push({
          source: filePath,
          what: `laptop deployment ${label} file has mode ${mode} (expected 0600)`,
          fix: `Run sudo chmod 0600 ${shellArg(filePath)} or ${upgradeHint}.`,
          note: true,
        })
      }
      // Validate laptop.json structure when readable by the current user (e.g. under sudo)
      // without ever printing its contents; record EACCES/EPERM as an inaccessible private path.
      if (filePath === paths.configPath) {
        try {
          const handle = await open(filePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
          let raw: string
          try {
            const handleStat = await handle.stat()
            if (handleStat.size > maxConfigBytes) {
              out.push(tooLargeFinding(filePath))
              continue
            }
            raw = await handle.readFile("utf8")
          } finally {
            await handle.close()
          }
          if (Option.isNone(Schema.decodeUnknownOption(Schema.fromJsonString(LaptopConfigSchema))(raw))) {
            out.push({
              source: filePath,
              what: "laptop.json is malformed",
              fix: `Run ${upgradeHint} to rewrite laptop.json.`,
              note: true,
            })
          }
        } catch (error) {
          const code = error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined
          if (code === "EACCES" || code === "EPERM") {
            noteInaccessible(filePath)
          } else {
            out.push({
              source: filePath,
              what: `could not read laptop.json (${code ?? "unknown"})`,
              fix: `Re-run sudo scro doctor to inspect ${filePath}.`,
              note: true,
            })
          }
        }
      }
    }

    // 3. Seam Unix domain sockets (metadata only via lstat; record EACCES/EPERM inside 0700 runDir).
    const socketChecks: ReadonlyArray<readonly [string, string]> = [
      ["gate seam socket", paths.gateSeamSocketPath],
      ["proxy fetch socket", paths.proxyFetchSocketPath],
    ]
    for (const [label, socketPath] of socketChecks) {
      const res = await lstatClassified(socketPath, lstatFn)
      if (res._tag === "Inaccessible") {
        noteInaccessible(socketPath)
        continue
      }
      if (res._tag === "Missing") {
        out.push({
          source: socketPath,
          what: `laptop deployment ${label} is missing`,
          fix: `Start the laptop deployment services or run ${upgradeHint}.`,
          note: true,
        })
        continue
      }
      if (res._tag === "Error") {
        out.push({
          source: socketPath,
          what: `could not inspect laptop deployment ${label} (${res.code})`,
          fix: `Re-run sudo scro doctor to inspect ${socketPath}.`,
          note: true,
        })
        continue
      }
      const st = res.stat
      if (st.isSymbolicLink() || !st.isSocket()) {
        out.push({
          source: socketPath,
          what: st.isSymbolicLink()
            ? `laptop deployment ${label} is a symlink (expected a Unix socket)`
            : `laptop deployment ${label} is not a Unix socket`,
          fix: `Remove the unexpected entry and run ${upgradeHint}.`,
          note: true,
        })
        continue
      }
      const modeBits = st.mode & 0o7777
      if (modeBits !== 0o600) {
        const mode = modeBits.toString(8).padStart(4, "0")
        out.push({
          source: socketPath,
          what: `laptop deployment ${label} has mode ${mode} (expected 0600)`,
          fix: `Run ${upgradeHint} to recreate ${label} with mode 0600.`,
          note: true,
        })
      }
    }

    // 4. Service units (and Linux socket units) present, regular non-symlink files, and not group/world-writable.
    const unitChecks: Array<readonly [string, string, LstatResult]> = [
      ["proxy", paths.proxyServicePath, proxyUnitRes],
      ["gate", paths.gateServicePath, gateUnitRes],
    ]
    if (platform === "linux") {
      const socketCandidates: ReadonlyArray<readonly [string, string | undefined]> = [
        ["proxy listener socket", paths.proxyProxySocketUnitPath],
        ["vault listener socket", paths.proxyVaultSocketUnitPath],
        ["proxy fetch socket", paths.proxyFetchSocketUnitPath],
        ["gate UI socket", paths.gateUiSocketUnitPath],
        ["gate seam socket", paths.gateSeamSocketUnitPath],
      ]
      for (const [label, unitPath] of socketCandidates) {
        if (unitPath === undefined) continue
        const res = await lstatClassified(unitPath, lstatFn)
        unitChecks.push([label, unitPath, res])
      }
    }
    for (const [label, unitPath, res] of unitChecks) {
      if (res._tag === "Missing") {
        out.push({
          source: unitPath,
          what: `laptop deployment ${label} unit is missing`,
          fix: `Run ${upgradeHint} to reinstall the missing unit.`,
          note: true,
        })
      } else if (res._tag === "Inaccessible") {
        out.push({
          source: unitPath,
          what: `laptop deployment ${label} unit is inaccessible to the current user`,
          fix: `Re-run sudo scro doctor to inspect ${unitPath}.`,
          note: true,
        })
      } else if (res._tag === "Error") {
        out.push({
          source: unitPath,
          what: `could not inspect laptop deployment ${label} unit (${res.code})`,
          fix: `Re-run sudo scro doctor to inspect ${unitPath}.`,
          note: true,
        })
      } else if (res.stat.isSymbolicLink() || !res.stat.isFile()) {
        out.push({
          source: unitPath,
          what: res.stat.isSymbolicLink()
            ? `laptop deployment ${label} unit is a symlink (expected a regular file)`
            : `laptop deployment ${label} unit is not a regular file`,
          fix: `Run ${upgradeHint} to replace it with a regular root-owned unit file.`,
          note: true,
        })
      } else if ((res.stat.mode & 0o022) !== 0) {
        const mode = (res.stat.mode & 0o777).toString(8).padStart(4, "0")
        out.push({
          source: unitPath,
          what: `laptop deployment ${label} unit is writable by group or other users (mode ${mode})`,
          fix: `Run sudo chmod 0644 ${shellArg(unitPath)} or ${upgradeHint}.`,
          note: true,
        })
      }
    }

    // 5. macOS Time Machine exclusion check on stat-able data directories.
    if (platform === "darwin") {
      const runTmutil = deps.runTmutil ?? runTmutilDefault
      for (const dir of [paths.proxyDataDir, paths.gateDataDir]) {
        if (!dirStats.has(dir)) continue
        try {
          const res = await runTmutil(dir)
          if (res !== undefined && res.code === 0 && /\[Included\]/i.test(res.stdout)) {
            out.push({
              source: dir,
              what: "laptop deployment data directory is included in Time Machine backups",
              fix: `Run sudo tmutil addexclusion ${shellArg(dir)} to keep CA keys and vault data out of backups.`,
              note: true,
            })
          }
        } catch {
          // Ignore passive tmutil failures.
        }
      }
    }

    // 6. Confinement readiness check.
    if (platform === "linux") {
      const resolveBwrap = deps.resolveBwrap ?? (() => resolveBwrapBinary())
      const bwrap = await resolveBwrap().catch(() => undefined)
      if (bwrap === undefined) {
        out.push({
          source: "whole-agent confinement",
          what: "root-owned bubblewrap (bwrap) was not found at /usr/bin/bwrap or /bin/bwrap",
          fix: "Laptop deployments require whole-agent confinement (scro run --confinement=whole-agent). Install bubblewrap (e.g. sudo apt-get install -y bubblewrap).",
          note: true,
        })
      }
    } else if (platform === "darwin") {
      const checkSeatbelt = deps.checkSeatbelt ?? checkSeatbeltDefault
      const ok = await checkSeatbelt().catch(() => false)
      if (!ok) {
        out.push({
          source: "whole-agent confinement",
          what: `${SEATBELT_BINARY} is missing or not executable`,
          fix: `Laptop deployments require whole-agent confinement (scro run --confinement=whole-agent). Ensure ${SEATBELT_BINARY} is present and executable.`,
          note: true,
        })
      }
    }

    if (inaccessiblePrivatePaths.length > 0) {
      const count = inaccessiblePrivatePaths.length
      out.push({
        source: paths.baseDir,
        what: `could not verify ${count} private laptop deployment path${count === 1 ? "" : "s"} without root (${inaccessiblePrivatePaths.join(", ")})`,
        fix: "Run sudo scro doctor to verify 0600 key, config, and socket permissions.",
        note: true,
      })
    }

    return out
  })

export const checkLaptopDeployment = laptopNotes

/** Every bypass and note scro doctor finds, in the order it reads the places. */
export const runDoctor = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const imported = yield* fromImportSources
  const ghHosts = yield* lineCheck(
    (m) => [join(configHome(m), "gh", "hosts.yml")],
    ghHostsToken(),
    () => "a GitHub token in gh's hosts file",
    yield* ghHostsLogoutFixForEnv(machine.env),
  )
  const git = yield* fromGitRemotes
  const findings: ReadonlyArray<Finding> = [
    ...fromEnvironment(machine.env),
    ...(yield* scroDirNotes(machine.home)),
    ...(yield* confinementNotes(machine)),
    ...(yield* laptopNotes(machine)),
    ...(yield* fromRcFiles),
    ...imported.findings,
    ...ghHosts,
    ...(yield* lineCheck(
      (m) => [join(m.home, ".git-credentials"), join(configHome(m), "git", "credentials")],
      gitCredentialHost,
      (host) => `a password or token for ${host}`,
      "Delete the line; the proxy process attaches the token for the hosts it holds one for.",
    )),
    ...git.findings,
    ...(yield* fromProxyPasswords(git.helpers)),
    ...(yield* fromProxyCa),
    ...(yield* fromNetrc),
    ...(yield* withRegistryImport(npmSource, yield* lineCheck((m) => [join(m.home, ".npmrc")], npmKey, () => "an npm token or password", "Delete the line."))),
    ...(yield* fromDocker),
    ...(yield* withRegistryImport(pypiSource, yield* fromPypirc)),
    ...(yield* withRegistryImport(
      cargoSource,
      yield* lineCheck((m) => [join(m.home, ".cargo", "credentials.toml"), join(m.home, ".cargo", "credentials")], cargoToken, () => "a Cargo registry token", "Run cargo logout, with --registry NAME for a registry other than crates.io."),
    )),
    ...(yield* fromTerraform),
    ...(yield* fromHuggingFace),
    ...(yield* fromGoogle),
    ...(yield* fromWorkspaceLogins),
    ...(yield* fromAzure),
    ...(yield* fromCloudflareLogins),
    ...(yield* fromCloudflaredCert),
    ...(yield* fromRailwayLogin),
    // fly auth logout revokes the saved token with its logOut mutation, then clears it (superfly/flyctl internal/command/auth/logout.go).
    ...(yield* lineCheck(flyConfig, flyConfigValue("access_token"), () => "a Fly.io login of flyctl", "Run fly auth logout: it revokes the login on Fly.io and clears the file.")),
    // A WireGuard peer's private key reaches the org's private network, where scro sees nothing (docs/design/fly.md §2.3).
    ...(yield* lineCheck(
      flyConfig,
      flyConfigValue("localprivate"),
      () => "a WireGuard peer's private key of flyctl",
      "Delete its block under wire_guard_state. Remove the peer on Fly.io too (fly wireguard remove) if an agent may have read the key.",
    )),
    ...(yield* fromSessionSyncer),
    ...(yield* fromSshConfig),
    ...(yield* fromSshKeys),
    ...(yield* fromMcpConfigs),
    ...(yield* fromMcpTokenStores),
  ]
  return findings.some((f) => githubSshWhats.has(f.what)) ? [...findings, githubSshKeyNote] : findings
})

/** What `scro doctor` prints: each bypass, then each note, on its own line, never a value. */
export const doctorLines = (findings: ReadonlyArray<Finding>, notes: ReadonlyArray<Finding> = []): ReadonlyArray<string> => {
  const where = (f: Finding) => [f.source, f.line === undefined ? "" : ` line ${f.line}`, f.name === undefined ? "" : `: ${f.name}`].join("")
  const line = (f: Finding) => `  ${where(f)}: ${f.what}. ${f.fix}`
  const read = `It read ${doctorPlaces.join(", ")}. It reads no secret from a keychain, and cannot read a credential helper's own store, a Linux desktop keyring, claude.ai connectors or another harness's MCP config.`
  const noteLines =
    notes.length === 0
      ? []
      : [notes.length === 1 ? "1 note, which leaves the exit code at 0:" : `${notes.length} notes, which leave the exit code at 0:`, ...notes.map(line)]
  const lines =
    findings.length === 0
      ? ["No bypass found on this machine.", ...noteLines, read]
      : [
          findings.length === 1
            ? "1 bypass on this machine reaches its service without scro:"
            : `${findings.length} bypasses on this machine reach their services without scro:`,
          ...findings.map(line),
          "Store each token you need in the vault, then fix or remove each bypass here. scro doctor prints no value.",
          ...noteLines,
          read,
        ]
  return lines.map(escapeTerminal)
}

/** What `scro doctor` prints on gateway and token forwarder service checks, one line per issue. */
export const serviceLines = (checks: ReadonlyArray<ServiceCheck>): ReadonlyArray<string> =>
  checks.map((c) => `${c.kind === "gateway" ? "Loopback gateway" : "Token forwarder"}: ${c.path}: ${c.issue}. ${c.fix}`).map(escapeTerminal)
