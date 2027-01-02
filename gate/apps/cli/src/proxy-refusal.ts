/**
 * The proxy listener's reason for refusing a CONNECT with `407`. The proxy
 * process writes it as the body of that answer, such as "scro: capability
 * token expired at …" (`refuseKeepingOpen`, `proxy/internal/proxy/proxy.go`),
 * but Bun's `fetch`, like gh, git and curl, reports only the status. So after
 * a `407` the CLI sends one CONNECT of its own and reads the body.
 *
 * The CONNECT carries the capability token from `HTTPS_PROXY` as `fetch` does,
 * only to that proxy host, and over TLS only once the listener's certificate
 * verifies against the system roots and the CAs in `SSL_CERT_FILE` and
 * `NODE_EXTRA_CA_CERTS`. Nothing here prints the token.
 */
import { readFileSync } from "node:fs"
import { connect as connectTcp, isIP, type Socket } from "node:net"
import { connect as connectTls, rootCertificates } from "node:tls"
import { Effect } from "effect"

/** How long the CONNECT and its answer may take. */
const timeoutMillis = 10_000

/** The longest answer read: a refusal is one short line. */
const maxBytes = 16_384

/** The CAs Bun's `fetch` trusts besides the system roots. */
const extraCAs = (): Array<string> =>
  ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"].flatMap((name) => {
    const path = process.env[name]
    if (path === undefined || path === "") return []
    try {
      return [readFileSync(path, "utf8")]
    } catch {
      return []
    }
  })

const maxQuestionRefusalChars = 500

const stripControlChars = (input: string): string => {
  let out = ""
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i)
    if (
      code === 0x034f ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x2028 && code <= 0x202e) ||
      (code >= 0x2060 && code <= 0x206f) ||
      (code >= 0xfe00 && code <= 0xfe0f) ||
      code === 0xfeff
    ) {
      continue
    }
    out += code <= 0x1f || (code >= 0x7f && code <= 0x9f) ? " " : (input[i] ?? "")
  }
  return out.trim()
}

const replyCommandForId = (id: string): string =>
  id.startsWith("bdp_") || id.startsWith("bda_") ? `scro bundle reply ${id}` : `scro approval reply ${id}`

/**
 * Surfaces a `question_pending` refusal clearly with the exact
 * `scro approval reply` or `scro bundle reply` command when a `407` or refusal
 * body carries a pending person question (supporting both `{ approval_id, question }`
 * and `{ turn_state, message, question, sessionPendingIds }` shapes).
 */
export const formatQuestionPendingRefusal = (text: string): string | undefined => {
  if (!text.includes("question_pending") && !text.includes("waiting_for_agent")) return undefined
  const idRegex = /\b((?:apr|bdp|bda)_[A-Za-z0-9_-]{1,64})\b/
  try {
    const parsed: unknown = JSON.parse(text)
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      const rawId = Reflect.get(parsed, "approval_id") ?? Reflect.get(parsed, "id")
      const rawMsg = Reflect.get(parsed, "message")
      const msgStr = typeof rawMsg === "string" ? rawMsg : ""
      const idStr =
        typeof rawId === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(rawId)
          ? rawId
          : idRegex.exec(msgStr)?.[1]
      const question = Reflect.get(parsed, "question")
      const qRaw =
        typeof question === "string"
          ? question
          : typeof question === "object" && question !== null
            ? typeof Reflect.get(question, "text") === "string"
              ? String(Reflect.get(question, "text"))
              : typeof Reflect.get(question, "message") === "string"
                ? String(Reflect.get(question, "message"))
                : undefined
            : undefined
      const qText = qRaw === undefined ? undefined : stripControlChars(qRaw).slice(0, maxQuestionRefusalChars)
      const rawSiblings = Reflect.get(parsed, "sessionPendingIds")
      const siblings = Array.isArray(rawSiblings)
        ? rawSiblings.filter((s): s is string => typeof s === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(s) && s !== idStr)
        : []
      if (idStr !== undefined) {
        const lines = [`scro: question_pending (${idStr}): the person asked a question before deciding.`]
        if (qText !== undefined && qText !== "") lines.push(`Question: ${qText}`)
        lines.push(`Reply with: ${replyCommandForId(idStr)} "<your plain-text answer>"`)
        if (siblings.length > 0) {
          lines.push(`Other pending approvals in this session: ${siblings.join(" ")} — wait with: scro approval wait ${siblings.join(" ")}`)
        }
        return lines.join("\n")
      }
    }
  } catch {
    // Fall through to plain-text extraction.
  }
  const idMatch = idRegex.exec(text)
  const cleanLine = stripControlChars(text.split("\n")[0] ?? "").slice(0, maxQuestionRefusalChars)
  if (idMatch?.[1] !== undefined) {
    const id = idMatch[1]
    const prefix = cleanLine.startsWith("scro: ") ? cleanLine : `scro: question_pending (${id}): ${cleanLine}`
    return `${prefix}\nReply with: ${replyCommandForId(id)} "<your plain-text answer>"`
  }
  return undefined
}

/**
 * The `scro:` line of a complete `407` answer in `data`; `null` for a complete
 * answer without one, or any other answer; `undefined` while the answer is
 * incomplete.
 */
export const refusalIn = (data: Buffer): string | null | undefined => {
  const end = data.indexOf("\r\n\r\n")
  if (end < 0) return undefined
  const head = data.subarray(0, end).toString("latin1").split("\r\n")
  if (!/^HTTP\/1\.[01] 407(?: |$)/.test(head[0] ?? "")) return null
  const lengths = head.filter((line) => /^content-length:/i.test(line)).map((line) => line.slice(line.indexOf(":") + 1).trim())
  const [length] = lengths
  if (lengths.length !== 1 || length === undefined || !/^\d{1,5}$/.test(length)) return null
  const body = data.subarray(end + 4)
  if (body.length < Number(length)) return undefined
  const rawBody = body.subarray(0, Number(length)).toString("utf8")
  const questionRefusal = formatQuestionPendingRefusal(rawBody)
  if (questionRefusal !== undefined) return questionRefusal
  const [line = ""] = rawBody.split("\n")
  const text = line.trim()
  return /^scro: [\x20-\x7e]{1,400}$/.test(text) ? text : null
}

/**
 * Sends one CONNECT to `target` (`host:port`) through `proxy`, over TLS that
 * trusts only `ca`, and gives the answer to `parse`: `undefined` waits for
 * more of it, `null` gives up. Succeeds with `undefined` when `parse` gives up
 * or the proxy cannot be reached.
 */
const sendConnect = <A>(proxy: URL, target: string, ca: ReadonlyArray<string>, parse: (data: Buffer) => A | null | undefined) =>
  Effect.callback<A | undefined>((resume) => {
    const tls = proxy.protocol === "https:"
    if (!tls && proxy.protocol !== "http:") return resume(Effect.succeed(undefined))
    const host = proxy.hostname.replace(/^\[(.*)\]$/, "$1")
    const port = proxy.port === "" ? (tls ? 443 : 80) : Number(proxy.port)
    let credentials: string
    try {
      credentials = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`
    } catch {
      return resume(Effect.succeed(undefined))
    }
    const request = [
      `CONNECT ${target} HTTP/1.1`,
      `Host: ${target}`,
      ...(proxy.username === "" ? [] : [`Proxy-Authorization: Basic ${Buffer.from(credentials).toString("base64")}`]),
      "",
      "",
    ].join("\r\n")
    const socket: Socket = tls
      ? connectTls({
          host,
          port,
          ...(isIP(host) === 0 ? { servername: host } : {}),
          ca: [...ca],
          ALPNProtocols: ["http/1.1"],
        })
      : connectTcp({ host, port })
    let data = Buffer.alloc(0)
    let settled = false
    const done = (answer: A | undefined) => {
      if (settled) return
      settled = true
      socket.destroy()
      resume(Effect.succeed(answer))
    }
    socket.setTimeout(timeoutMillis, () => done(undefined))
    socket.on("error", () => done(undefined))
    socket.once(tls ? "secureConnect" : "connect", () => socket.write(request))
    socket.on("data", (chunk: Buffer) => {
      data = Buffer.concat([data, chunk])
      const answer = parse(data)
      if (answer !== undefined || data.length > maxBytes) done(answer ?? undefined)
    })
    socket.on("end", () => done(parse(data) ?? undefined))
    return Effect.sync(() => socket.destroy())
  })

/**
 * The reason the proxy listener at `proxy` gives for refusing a CONNECT to
 * `target` (`host:port`), or `undefined` when it gives none, cannot be
 * reached, or does not refuse with `407`. `cas` are the CAs trusted besides
 * the system roots.
 */
export const proxyRefusal = (proxy: URL, target: string, cas: ReadonlyArray<string> = extraCAs()) =>
  sendConnect(proxy, target, [...rootCertificates, ...cas], refusalIn)

/** Whether the vault still lists a machine token as unexpired: `unknown` when the proxy listener did not say. */
export type MachineTokenStatus = "active" | "inactive" | "unknown"

/** The refusals of a token that is revoked, replaced or expired (`tokenRefusal` and `refTokenExpired`, `proxy/internal/proxy/`). */
const inactiveToken = /^scro: machine token (?:missing, unknown or expired|expired at )/

/** The refusals of a token that is on the vault's list, but not usable from here or yet (`authenticate`, `verifyConnectKeyProofDetailed`). */
const listedToken = /^scro: machine token (?:not valid from this address|waits for its first use|requires its enrolled machine key)/

/** What a CONNECT's answer says of the machine token it carried; `null` when nothing, `undefined` while it is incomplete. */
export const tokenStatusIn = (data: Buffer): MachineTokenStatus | null | undefined => {
  const end = data.indexOf("\r\n\r\n")
  if (end < 0) return undefined
  if (/^HTTP\/1\.[01] 200(?: |\r)/.test(data.subarray(0, end + 2).toString("latin1"))) return "active"
  const refusal = refusalIn(data)
  if (refusal === undefined || refusal === null) return refusal
  return inactiveToken.test(refusal) ? "inactive" : listedToken.test(refusal) ? "active" : null
}

/**
 * Asks the proxy listener of `proxyUrl` (`https://AGENT:TOKEN@HOST:PORT`)
 * whether its machine token is still active, over TLS that trusts only the proxy
 * CA `caPem`.
 */
export const machineTokenStatus = (proxyUrl: URL, caPem: string): Effect.Effect<MachineTokenStatus> =>
  proxyUrl.protocol !== "https:"
    ? Effect.succeed("unknown")
    : Effect.map(sendConnect(proxyUrl, "scro.agent:443", [caPem], tokenStatusIn), (answer) => answer ?? "unknown")
