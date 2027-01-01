/**
 * An env file, `~/.config/scro/env` or `env.<agent id>` beside it, as
 * `scro setup env` rewrites it: its own `HTTPS_PROXY` line, the git
 * credential lines, then the setup lines `GET /v1/setup-lines` serves
 * (`docs/design/key-onboarding.md` §4.6).
 * The file is shell, so each served line must have one of the shapes the
 * vault page prints, or none is written.
 */
import { randomBytes } from "node:crypto"
import { mkdir, mkdtemp, open, readFile, rename, rm, rmdir, symlink, unlink, writeFile } from "node:fs/promises"
import { dirname, join } from "node:path"
import { Effect } from "effect"
import { openTrustedEnvFile } from "./setup-trust"

/** The CA bundle write in `presets.CALines`, also used by local setup. */
export const caBundleLine = '(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :'

/** Upgrade the exact bundle line served by older proxies or kept in an existing env file. */
const normalizeSetupLine = (line: string): string =>
  line === 'cat "$roots" "$HOME/.config/scro/ca.pem" > "$HOME/.config/scro/ca-bundle.pem.$$"; mv -f "$HOME/.config/scro/ca-bundle.pem.$$" "$HOME/.config/scro/ca-bundle.pem"'
    ? caBundleLine
    : line

/** An opened source for the shell. A legacy file gets a private, unlinked copy so loading it can't replace a concurrent refresh. */
export const openEnvSource = async (home: string, path: string) => {
  const file = await openTrustedEnvFile(home, path)
  let useOriginal = false
  try {
    let text = ""
    // The legacy command is ASCII. A one-byte encoding preserves every other byte of the file.
    for await (const chunk of file.createReadStream({ start: 0, encoding: "latin1", autoClose: false })) text += chunk
    const normalized = text.split("\n").map(normalizeSetupLine).join("\n")
    if (text === normalized) {
      useOriginal = true
      return file
    }
    const dir = await mkdtemp(join(dirname(path), ".load-"))
    try {
      const snapshot = join(dir, "source")
      await writeFile(snapshot, normalized, { encoding: "latin1", mode: 0o600, flag: "wx" })
      const source = await open(snapshot, "r")
      try {
        await rm(dir, { recursive: true })
        return source
      } catch (error) {
        await source.close()
        throw error
      }
    } catch (error) {
      await rm(dir, { recursive: true, force: true })
      throw error
    }
  } finally {
    if (!useOriginal) await file.close()
  }
}

/** The CA lines, as `presets.CALines` prints them: the `SSL_CERT_DIR` line only with a CA hash. */
const caLines: ReadonlySet<string> = new Set([
  'roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem',
  caBundleLine,
  'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
  'export SSL_CERT_DIR="$HOME/.config/scro/certs"',
  'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
  'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
  'export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"',
])

/** `NO_PROXY` holds names and IPv4 or IPv6 addresses and prefixes, comma-separated. */
const noProxyLine = /^export NO_PROXY=[0-9a-z.:][0-9a-z.:/-]*(?:,[0-9a-z.:][0-9a-z.:/-]*)*$/
const noProxyCopy = 'export no_proxy="$NO_PROXY"'
/** A comment the person reads in the file: nothing a terminal acts on. */
const commentLine = /^# [^\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]*$/u
/**
 * A preset's setup line or a placeholder line: a D150 name, then a word or
 * one other variable, quoted. Lower case names too, since a placeholder
 * name may have them.
 */
const assignmentLine = /^export ([A-Za-z_][A-Za-z0-9_]{0,63})=(?:[A-Za-z0-9_.-]{1,256}|"\$[A-Za-z_][A-Za-z0-9_]*")$/

const proxyLine = /^export HTTPS_PROXY=/

/**
 * The git credential lines follow the proxy line and clear earlier helpers
 * that match its URL. A matching helper can keep a copy of the proxy password.
 * `GIT_CONFIG_PARAMETERS` is the list `git -c` adds to. A later matching
 * helper can extend the list again. Sourcing the file leaves a trailing reset.
 */
export const gitCredentialLines: ReadonlyArray<string> = [
  "# Clears earlier Git credential helpers that match this proxy URL",
  `case "$HTTPS_PROXY" in *://*@*) _scro_git="'credential.\${HTTPS_PROXY%%://*}://\${HTTPS_PROXY##*@}.helper='"; case " \${GIT_CONFIG_PARAMETERS-}" in *" $_scro_git") ;; *) export GIT_CONFIG_PARAMETERS="\${GIT_CONFIG_PARAMETERS:+$GIT_CONFIG_PARAMETERS }$_scro_git" ;; esac; unset _scro_git ;; esac`,
]

/** An env file's text: `proxy`, its `HTTPS_PROXY` line, the git credential lines, then `setup` without them. */
export const envFileText = (proxy: string, setup: ReadonlyArray<string>): string => {
  const lines = setup.filter((l) => !gitCredentialLines.includes(l)).map(normalizeSetupLine)
  return `${[proxy, ...gitCredentialLines, ...lines].join("\n")}\n`
}

const setsName = /^export ([A-Za-z_][A-Za-z0-9_]*)=/

/** Whether a served line may go in the env file. The file's own `HTTPS_PROXY` line stays its only one. */
export const isSetupLine = (line: string): boolean => {
  if (caLines.has(normalizeSetupLine(line)) || line === noProxyCopy || noProxyLine.test(line) || commentLine.test(line)) return true
  const name = assignmentLine.exec(line)?.[1]
  if (name === undefined) return false
  const upper = name.toUpperCase()
  return upper !== "HTTPS_PROXY" && upper !== "NO_PROXY"
}

/** The names `lines` export, but `HTTPS_PROXY`, in order, once each. */
const namesSet = (lines: ReadonlyArray<string>): ReadonlyArray<string> => [
  ...new Set(lines.flatMap((l) => setsName.exec(l)?.[1] ?? []).filter((n) => n !== "HTTPS_PROXY")),
]

/** The agent id rule (the proxy process's `agentIDPattern`): lowercase, safe in a file name and a shell word. */
export const agentIdShape = /^[a-z0-9][a-z0-9._-]{0,63}$/

/** Agent ids minted before lowercasing may still appear in existing env files. */
export const storedAgentIdShape = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

/** Whether `hostname` names loopback: `localhost`, `127.0.0.1`, or `[::1]`. */
export const isLoopbackHost = (hostname: string): boolean => {
  const lower = hostname.toLowerCase()
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1"
}

/** The agent id in a proxy URL's username, which may carry `+LABEL` and/or `~SUFFIX`: `AGENT[+LABEL][~SUFFIX]`. */
const agentOfUsername = (username: string): string => {
  const name = decodeURIComponent(username)
  const tilde = name.indexOf("~")
  const beforeTilde = tilde === -1 ? name : name.slice(0, tilde)
  const plus = beforeTilde.indexOf("+")
  return plus === -1 ? beforeTilde : beforeTilde.slice(0, plus)
}

/** Whether `value` is a forwarder line's proxy URL: `http://AGENT[+LABEL][~SUFFIX]:scrofw_…@localhost:PORT`. */
export const isForwarderUrl = (value: string): boolean => {
  try {
    const url = new URL(value)
    const agent = agentOfUsername(url.username)
    return url.protocol === "http:" && storedAgentIdShape.test(agent) && url.password.startsWith("scrofw_") && isLoopbackHost(url.hostname) && url.port !== ""
  } catch {
    return false
  }
}

/** Whether `value` is a direct proxy URL holding a capability token: `https://AGENT[+LABEL][~SUFFIX]:scro_…@HOST:PORT`. */
export const isCapabilityTokenUrl = (value: string): boolean => {
  try {
    const url = new URL(value)
    const agent = agentOfUsername(url.username)
    return url.protocol === "https:" && storedAgentIdShape.test(agent) && url.password.startsWith("scro_")
  } catch {
    return false
  }
}

/** The lowercased agent id a proxy URL names when it is a proxy line's or a forwarder line's. */
export const proxyAgentId = (value: string): string | undefined => {
  if (!isCapabilityTokenUrl(value) && !isForwarderUrl(value)) return undefined
  try {
    return agentOfUsername(new URL(value).username).toLowerCase()
  } catch {
    return undefined
  }
}

/** Every non-empty URL value across all `export HTTPS_PROXY=` lines in `text`, with outer quotes stripped. */
export const proxyUrlsOf = (text: string): ReadonlyArray<string> => {
  const urls: Array<string> = []
  for (const line of text.split("\n")) {
    if (!proxyLine.test(line)) continue
    const value = line.replace(proxyLine, "").trim().replace(/^["']|["']$/g, "")
    if (value !== "") urls.push(value)
  }
  return urls
}

/** The URL value on the env file's last `export HTTPS_PROXY=` line (which `/bin/sh` applies), with any outer quotes stripped. */
export const proxyUrlOf = (text: string): string | undefined => {
  const urls = proxyUrlsOf(text)
  return urls.length === 0 ? undefined : urls[urls.length - 1]
}

/** Whether any `export HTTPS_PROXY=` line in `text` holds a forwarder line (`http://AGENT:scrofw_…@localhost:PORT`). */
export const hasForwarderLine = (text: string): boolean => proxyUrlsOf(text).some((url) => isForwarderUrl(url))

/** Whether any `export HTTPS_PROXY=` line in `text` holds a direct capability token (`https://AGENT:scro_…@HOST:PORT`). */
export const hasCapabilityTokenLine = (text: string): boolean => proxyUrlsOf(text).some((url) => isCapabilityTokenUrl(url))

/** Unique lowercased agent ids named on any direct capability-token `export HTTPS_PROXY=` line in `text`. */
export const capabilityTokenAgentsOf = (text: string): ReadonlyArray<string> => {
  const agents = new Set<string>()
  for (const url of proxyUrlsOf(text)) {
    if (!isCapabilityTokenUrl(url)) continue
    const id = proxyAgentId(url)
    if (id !== undefined) agents.add(id)
  }
  return [...agents]
}

/** Every `{ agent, token }` pair on any direct capability-token `export HTTPS_PROXY=` line in `text`. */
export const capabilityTokenPairsOf = (text: string): ReadonlyArray<{ readonly agent: string; readonly token: string }> => {
  const out: Array<{ readonly agent: string; readonly token: string }> = []
  for (const raw of proxyUrlsOf(text)) {
    if (!isCapabilityTokenUrl(raw)) continue
    try {
      const url = new URL(raw)
      const agent = agentOfUsername(url.username).toLowerCase()
      const token = decodeURIComponent(url.password)
      if (agent !== "" && token !== "") out.push({ agent, token })
    } catch {
      // ignore malformed URL
    }
  }
  return out
}

/** The first URL on a direct capability-token `export HTTPS_PROXY=` line in `text` that holds `token`. */
export const capabilityTokenUrlOf = (text: string, token: string): URL | undefined => {
  for (const raw of proxyUrlsOf(text)) {
    if (!isCapabilityTokenUrl(raw)) continue
    try {
      const url = new URL(raw)
      if (decodeURIComponent(url.password) === token) return url
    } catch {
      // ignore malformed URL or percent-encoding
    }
  }
  return undefined
}

/** Whether the env file `text` has a proxy line of an agent other than `agent` (ignoring case). */
export const holdsOtherAgent = (text: string, agent: string): boolean => {
  const lower = agent.toLowerCase()
  return text.split("\n").some((l) => {
    if (!proxyLine.test(l)) return false
    const existing = agentIdOf(l)
    return existing === undefined || existing !== lower
  })
}

/** The lowercased agent id the env file's `HTTPS_PROXY` line names, its proxy username (before any `+label`). */
export const agentIdOf = (text: string): string | undefined => {
  const value = proxyUrlOf(text)
  if (value === undefined) return undefined
  try {
    const name = agentOfUsername(new URL(value).username)
    return name === "" ? undefined : name.toLowerCase()
  } catch {
    return undefined
  }
}

export type Rewrite =
  | { readonly _tag: "Unchanged" }
  | { readonly _tag: "Changed"; readonly added: ReadonlyArray<string>; readonly removed: ReadonlyArray<string> }
  | { readonly _tag: "Refused"; readonly reason: string }

/** The env file's text with `served` after its first `HTTPS_PROXY` line, or why not. */
export const rewritten = (
  text: string,
  served: ReadonlyArray<string>,
): { readonly _tag: "Text"; readonly text: string; readonly rewrite: Rewrite } | { readonly _tag: "Refused"; readonly reason: string } => {
  const old = text.split("\n")
  const proxy = old.find((l) => proxyLine.test(l))
  if (proxy === undefined) {
    return { _tag: "Refused", reason: "it has no export HTTPS_PROXY= line. Run scro setup env --connect and paste the setup line the vault page prints for this machine's token" }
  }
  const bad = served.find((l) => !isSetupLine(l))
  if (bad !== undefined) {
    return {
      _tag: "Refused",
      reason: `the proxy process sent a line outside the setup line shapes, so scro changed nothing: ${JSON.stringify(bad.slice(0, 200))}`,
    }
  }
  const next = envFileText(proxy, served)
  if (next === text) return { _tag: "Text", text: next, rewrite: { _tag: "Unchanged" } }
  const before = namesSet(old)
  const after = namesSet(served)
  return {
    _tag: "Text",
    text: next,
    rewrite: {
      _tag: "Changed",
      added: after.filter((n) => !before.includes(n)),
      removed: before.filter((n) => !after.includes(n)),
    },
  }
}

export const readEnvFile = (path: string): Effect.Effect<string | undefined> =>
  Effect.tryPromise(() => readFile(path, "utf8")).pipe(Effect.orElseSucceed(() => undefined))

/** Prefix for atomic symlink owner markers in `~/.config/scro/.env-lock`. */
export const envLockOwnerPrefix = "owner:"

/** User-facing contention message for `~/.config/scro/.env-lock`, accounting for both CLI and vault shell commands. */
export const envLockBusyMessage =
  "Another scro env update may be running (CLI or vault shell command). Retry after it finishes. If none is running, remove ~/.config/scro/.env-lock (rm -rf ~/.config/scro/.env-lock) and retry"

/**
 * Serializes env and CA publication within a verified setup directory.
 * When `ownerToken` is supplied, acquires `.env-lock` in a single atomic `symlink` syscall
 * encoding the owner marker (zero window between lock acquisition and owner marking), still
 * colliding atomically (`EEXIST`) with directory locks from `mkdir`.
 */
export const withEnvPublicationLock = <A, E, R>(
  dir: string,
  publish: Effect.Effect<A, E, R>,
  ownerToken?: string,
) => {
  const lock = join(dir, ".env-lock")
  return Effect.acquireUseRelease(
    Effect.tryPromise({
      try: () =>
        ownerToken !== undefined
          ? symlink(`${envLockOwnerPrefix}${ownerToken}`, lock)
          : mkdir(lock, { mode: 0o700 }),
      catch: (error) => error instanceof Error && "code" in error && error.code === "EEXIST"
        ? envLockBusyMessage
        : error instanceof Error ? error.message : String(error),
    }),
    () => publish,
    // A cleanup problem cannot turn a committed rename into a write refusal.
    () => Effect.promise(() =>
      (ownerToken !== undefined ? unlink(lock) : rmdir(lock)).catch(() => undefined),
    ),
  ).pipe(Effect.uninterruptible)
}

/** Replaces `path` with `text` in one rename, readable only by its owner. */
export const writeEnvFile = (path: string, text: string): Effect.Effect<void, string> =>
  Effect.tryPromise({
    try: async () => {
      const temp = join(dirname(path), `.env.${process.pid}.${randomBytes(6).toString("hex")}`)
      try {
        await writeFile(temp, text, { mode: 0o600, flag: "wx" })
        await rename(temp, path)
      } catch (error) {
        await rm(temp, { force: true })
        throw error
      }
    },
    catch: (error) => (error instanceof Error ? error.message : String(error)),
  })
