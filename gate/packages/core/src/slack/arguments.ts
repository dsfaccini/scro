/**
 * How the gate reads a Slack call: the method from the path, and its
 * arguments from one place only.
 *
 * Slack merges the query with a form body, lets the form win, takes the last
 * of a repeated key, ignores JSON on a method that does not list it and
 * ignores a body whose `Content-Type` it does not know, still answering `ok`.
 * Each of those would let scro show arguments Slack never reads, so each is
 * refused here. `scripts/probe-slack.ts` repeats the probes they rest on.
 */
import { Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { hasDuplicateJsonKeys } from "../hetzner/classify"
import { utf8 } from "../digest"
import type { RetryRequest, Unclassified } from "../gate-module"
import { canonicalJson } from "../intent"
import { asJson, type Json, type JsonObject } from "../render-model"
import { type SlackMethod, slackMethodOf } from "./methods"

declare const TextDecoder: new (label: "utf-8", options: { readonly fatal: true; readonly ignoreBOM: true }) => { decode(input: Uint8Array): string }

export const slackApiHost = "slack.com"
export const slackFilesHost = "files.slack.com"

/** A call's arguments. A scalar is text, as a form sends it; a structured one is the JSON it holds. */
export type SlackArguments = Readonly<Record<string, Json>>

export type SlackCall =
  | { readonly _tag: "Method"; readonly url: string; readonly method: SlackMethod; readonly args: SlackArguments }
  /** A file download from `files.slack.com/files-pri/`. */
  | { readonly _tag: "Download"; readonly url: string; readonly file: string }

export const slackConversationPattern = /^[CDG][A-Z0-9]{8,}$/
export const slackUserPattern = /^[UW][A-Z0-9]{8,}$/
export const slackFilePattern = /^F[A-Z0-9]{8,}$/

const refuse = (code: string, message: string): Result.Result<never, Unclassified> => Result.fail({ code, message })

export const isObject = (value: Json | undefined): value is JsonObject => typeof value === "object" && value !== null && !Array.isArray(value)
export const isList = (value: Json | undefined): value is ReadonlyArray<Json> => Array.isArray(value)

/** Arguments that hold JSON. A form carries them as a JSON string, and Slack reads that string in a JSON body too. */
const structured: ReadonlySet<string> = new Set([
  "attachments",
  "blocks",
  "cells",
  "changes",
  "chunks",
  "comments",
  "criteria",
  "description_blocks",
  "dialog",
  "document_content",
  "files",
  "initial_fields",
  "metadata",
  "outputs",
  "profile",
  "prompts",
  "schema",
  "unfurled_attachments",
  "unfurls",
  "user_auth_blocks",
  "view",
])
/** Structured arguments Slack also takes as plain text, which stay text when they are not JSON. */
const maybeStructured: ReadonlySet<string> = new Set(["changes", "comments", "criteria", "schema", "profile", "outputs", "cells", "initial_fields"])

/** Lists of ids: a JSON list, or comma-separated text. */
const lists: ReadonlySet<string> = new Set(["channel_ids", "channels", "user_ids", "users"])

/** Yes-or-no arguments, which clients spell `true`, `True` or `1`. */
const flags: ReadonlySet<string> = new Set(["as_user", "include_num_members", "link_names", "mrkdwn", "reply_broadcast", "unfurl_links", "unfurl_media"])

/** Arguments scro reads to decide or to show, which must be text. */
const plain: ReadonlySet<string> = new Set([
  "canvas_id",
  "channel",
  "channel_id",
  "file",
  "icon_emoji",
  "icon_url",
  "initial_comment",
  "list_id",
  "markdown_text",
  "parse",
  "post_at",
  "text",
  "thread_ts",
  "ts",
  "user",
  "username",
])

const jsonText = Schema.decodeUnknownResult(Schema.fromJsonString(Schema.Unknown))

/** The strict JSON value of `text`: no key twice at any depth. */
const parseJson = (text: string): Json | undefined => {
  const parsed = jsonText(text)
  return Result.isFailure(parsed) || hasDuplicateJsonKeys(text) ? undefined : asJson(parsed.success)
}

const flagValue = (text: string): string => (/^(?:1|true)$/i.test(text) ? "true" : /^(?:0|false)$/i.test(text) ? "false" : text)

/** One argument as both encodings give it, so a message reads the same from JSON, a form or a query. */
const normalized = (name: string, value: Json): Result.Result<Json, Unclassified> => {
  if (value === null) return refuse("bad_argument", `remove the argument ${name}: it is null.`)
  if (structured.has(name)) {
    if (typeof value !== "string") return Result.succeed(value)
    if (value === "") return Result.succeed(value)
    const parsed = parseJson(value)
    if (parsed !== undefined) return Result.succeed(parsed)
    return maybeStructured.has(name) ? Result.succeed(value) : refuse("bad_argument", `${name} is not valid JSON, or repeats a key.`)
  }
  if (lists.has(name)) {
    const items = typeof value === "string" && value.startsWith("[") ? parseJson(value) : typeof value === "string" ? value.split(",").map((item) => item.trim()) : value
    if (!isList(items) || !items.every((item) => typeof item === "string")) return refuse("bad_argument", `${name} must be a list of ids.`)
    return Result.succeed(items.filter((item) => item !== ""))
  }
  const text = typeof value === "number" || typeof value === "boolean" ? String(value) : value
  if (typeof text !== "string" && (plain.has(name) || flags.has(name))) return refuse("bad_argument", `${name} must be text.`)
  return Result.succeed(typeof text === "string" && flags.has(name) ? flagValue(text) : text)
}

const argumentName = /^[a-z][a-z0-9_]*$/

const readArguments = (entries: ReadonlyArray<readonly [string, Json]>): Result.Result<SlackArguments, Unclassified> => {
  const args = new Map<string, Json>()
  for (const [name, value] of entries) {
    // Slack reads a `token` argument, which could act as someone else.
    if (name.trim().toLowerCase() === "token") return refuse("token_argument", "send the placeholder in the Authorization header, not as the token argument.")
    if (!argumentName.test(name)) return refuse("bad_argument", "cannot read an argument's name. Spell each argument as Slack documents it.")
    if (args.has(name)) return refuse("repeated_argument", `send the argument ${name} once.`)
    const read = normalized(name, value)
    if (Result.isFailure(read)) return Result.fail(read.failure)
    args.set(name, read.success)
  }
  return Result.succeed(Object.fromEntries(args))
}

const decodeForm = (text: string): ReadonlyArray<readonly [string, string]> | undefined => {
  const decode = (part: string) => decodeURIComponent(part.replaceAll("+", " "))
  try {
    return text.split("&").flatMap((pair) => {
      if (pair === "") return []
      const eq = pair.indexOf("=")
      return eq < 0 ? [[decode(pair), ""] as const] : [[decode(pair.slice(0, eq)), decode(pair.slice(eq + 1))] as const]
    })
  } catch {
    return undefined
  }
}

const bodyText = (call: AuthorizeRequest): string | undefined => {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(authorizeRequestBody(call))
  } catch {
    return undefined
  }
}

/** Exactly the two types Slack reads, with an optional UTF-8 charset. Slack compares the JSON type case-sensitively and the form type not; both must be in lower case here. */
const contentType = /^(application\/json|application\/x-www-form-urlencoded)(?:; ?charset=(?:utf-8|UTF-8))?$/

const bodyArguments = (call: AuthorizeRequest, method: SlackMethod): Result.Result<ReadonlyArray<readonly [string, Json]>, Unclassified> => {
  const type = contentType.exec(call.headers["content-type"] ?? "")?.[1]
  if (type === undefined) return refuse("content_type", "send the body as application/json or application/x-www-form-urlencoded, in lower case.")
  if (type === "application/json" && !method.json) {
    return refuse("json_ignored", `Slack ignores JSON on ${method.name}. Send it as application/x-www-form-urlencoded.`)
  }
  const text = bodyText(call)
  if (text === undefined) return refuse("bad_body", "the body is not valid UTF-8.")
  if (type === "application/json") {
    const parsed = parseJson(text)
    return isObject(parsed) ? Result.succeed(Object.entries(parsed)) : refuse("bad_body", "the body is not a JSON object, or repeats a key.")
  }
  const form = decodeForm(text)
  return form === undefined ? refuse("bad_body", "the form body is not valid URL encoding.") : Result.succeed(form)
}

const queryArguments = (query: string): Result.Result<ReadonlyArray<readonly [string, Json]>, Unclassified> => {
  const pairs = decodeForm(query)
  return pairs === undefined ? refuse("bad_query", "the query is not valid URL encoding.") : Result.succeed(pairs)
}

const urlParts = /^https:\/\/([^/?#]+)(\/[^?#]*)(?:\?([^#]*))?$/

const readDownload = (call: AuthorizeRequest, path: string, query: string | undefined): Result.Result<SlackCall, Unclassified> => {
  const file = /^\/files-pri\/[TE][A-Z0-9]+-(F[A-Z0-9]{8,})\/[A-Za-z0-9._~%!$&'()*+,;=:@/-]+$/.exec(path)?.[1]
  if (file === undefined || /%2f|%5c|%2e|\/\.{1,2}(?:\/|$)|\/\//i.test(path)) {
    return refuse("bad_path", `cannot tell which file the address names. Use the file's url_private_download from files.info.`)
  }
  if (call.method !== "GET") return refuse("bad_verb", `${slackFilesHost} only takes GET through scro.`)
  if (call.body_b64 !== "" || call.body_truncated) return refuse("bad_body", "a file download takes no body.")
  const params = query === undefined ? [] : decodeForm(query)
  const known = params !== undefined && params.every(([name, value]) => (name === "origin_team" || name === "origin_channel") && /^[A-Z0-9]+$/.test(value))
  if (!known) return refuse("bad_query", "a file download takes no query besides origin_team and origin_channel.")
  return Result.succeed({ _tag: "Download", url: `https://${slackFilesHost}${path}`, file })
}

/** Reads one call, or says why Slack may read it otherwise than scro would. */
export const readSlackCall = (call: AuthorizeRequest): Result.Result<SlackCall, Unclassified> => {
  const [, host, path, query] = urlParts.exec(call.url) ?? []
  if (host === undefined || path === undefined) return refuse("bad_url", "the address is not a plain https address.")
  if (host === slackFilesHost) return readDownload(call, path, query)
  if (host !== slackApiHost) return refuse("wrong_host", `the slack gate serves only ${slackApiHost} and ${slackFilesHost}.`)
  const name = /^\/api\/([A-Za-z0-9.]+)$/.exec(path)?.[1]
  if (name === undefined) return refuse("bad_path", `cannot tell which method the path names. Call https://${slackApiHost}/api/<method>, spelled as Slack documents it.`)
  if (name === "admin" || name.startsWith("admin.")) return refuse("admin_method", "Slack's admin methods are not supported. Ask the person to do this in Slack's admin settings.")
  const method = slackMethodOf(name)
  if (method === undefined) return refuse("unknown_method", `unknown Slack method ${name}. Method names are case-sensitive.`)
  if (method.name === "files.upload") return refuse("files_upload", "Slack replaced files.upload. Use files.getUploadURLExternal, then files.completeUploadExternal.")
  if (method.name === "users.setPhoto") return refuse("set_photo", "users.setPhoto is not supported: it needs a multipart upload. Ask the person to set the photo in Slack.")
  if (call.method !== "GET" && call.method !== "POST") return refuse("bad_verb", "send Slack methods as POST or GET.")
  const encoding = call.headers["content-encoding"]
  if (encoding !== undefined && encoding !== "identity") return refuse("encoded_body", "send the body without Content-Encoding.")
  if (call.body_truncated) return refuse("too_long", "this message is too long to review. Split it, or upload it as a file.")
  const hasBody = call.body_b64 !== ""
  if (hasBody && query !== undefined && query !== "") return refuse("two_places", "send the arguments in the body or in the query, not both.")
  if (hasBody && call.method === "GET") return refuse("bad_verb", "send a body with POST, not GET.")
  const sent = hasBody ? bodyArguments(call, method) : queryArguments(query ?? "")
  return Result.map(Result.flatMap(sent, readArguments), (args): SlackCall => ({ _tag: "Method", url: `https://${slackApiHost}/api/${name}`, method, args }))
}

/** A scalar argument, or `undefined` when it is absent or empty. */
export const textArgument = (args: SlackArguments, name: string): string | undefined => {
  const value = args[name]
  return typeof value === "string" && value !== "" ? value : undefined
}

/** The ids a list argument, or a scalar one, names. */
export const idsArgument = (args: SlackArguments, name: string): ReadonlyArray<string> => {
  const value = args[name]
  if (isList(value)) return value.filter((item) => typeof item === "string")
  return typeof value === "string" && value !== "" ? [value] : []
}

/**
 * What a retry's fingerprint hashes: the parsed arguments, so the same
 * message as a form or as JSON, in any key order, joins its approval. A `GET`
 * keeps its own: its arguments are in the address the approval signs.
 */
export const slackRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined => {
  const read = readSlackCall(call)
  if (Result.isFailure(read) || read.success._tag !== "Method" || call.method !== "POST") return undefined
  const args = canonicalJson(read.success.args)
  if (Result.isFailure(args)) return undefined
  const { "content-type": _type, "content-length": _length, ...headers } = call.headers
  return { headers, body: utf8(args.success) }
}
