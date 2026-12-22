/**
 * What readers will see of a message, as plain text, and whether it notifies
 * a group. Slack renders `blocks` in place of `text`, which it then uses for
 * the notification only, so the approval shows the blocks first and the
 * notification text beside them when it differs. A link shows its real
 * address beside its label. What this cannot render is named, never dropped
 * (C-approval-names-unshown-fields).
 */
import { Result } from "effect"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import type { Json, JsonObject } from "../render-model"
import { isList, isObject, type SlackArguments, textArgument } from "./arguments"
import type { SlackMethodName } from "./methods"
import { timeWords } from "./words"

/** The name scro looked up for an id a message mentions; `undefined` leaves the id. */
export type SlackNameOf = (id: string) => string | undefined

export interface SlackMessagePart {
  readonly key: "message" | "attachments" | "notification" | "previews"
  readonly label: string
  readonly text: string
}

export interface SlackMessage {
  /** In the order readers see them. */
  readonly parts: ReadonlyArray<SlackMessagePart>
  /** The fields that change the message and that no part shows. */
  readonly unshown: ReadonlyArray<string>
}

// ---------------------------------------------------------------- broadcast

const stringsOf = (value: Json): ReadonlyArray<string> =>
  typeof value === "string" ? [value] : isList(value) ? value.flatMap(stringsOf) : isObject(value) ? Object.values(value).flatMap(stringsOf) : []

const objectsOf = (value: Json): ReadonlyArray<JsonObject> =>
  isList(value) ? value.flatMap(objectsOf) : isObject(value) ? [value, ...Object.values(value).flatMap(objectsOf)] : []

/** `<!here>`, `<!channel>`, `<!everyone>`, `<!subteam^…>` and any `<!…>` scro does not know. Only a date notifies nobody. */
const specialMention = /<!(?!date\^)/i
/** `@here` and its like, as Slack finds them in text it parses. */
const plainMention = /(?:^|[^\p{L}\p{N}_])@(?:here|channel|everyone)(?![\p{L}\p{N}_])/iu
/** Any `@name`, which `link_names` turns into a user group's mention. */
const anyMention = /(?:^|[^\p{L}\p{N}_])@[\p{L}\p{N}]/u

/** The arguments whose text readers see. */
const messageArguments = ["text", "markdown_text", "blocks", "attachments", "unfurled_attachments", "chunks", "initial_comment", "unfurls"] as const

/** Text Slack formats by rules scro cannot tell from the request, so a plain `@here` in it counts. */
const isMarkdown = (object: JsonObject): boolean => object.type === "markdown" || object.type === "markdown_text"

/** Whether the message notifies a group: true whenever scro cannot tell. */
export const isSlackBroadcast = (method: SlackMethodName, args: SlackArguments): boolean => {
  const values = messageArguments.flatMap((name) => {
    const value = args[name]
    return value === undefined ? [] : [value]
  })
  if (values.flatMap(stringsOf).some((text) => specialMention.test(text))) return true
  const objects = values.flatMap(objectsOf)
  if (objects.some((o) => o.type === "broadcast" || o.type === "usergroup")) return true
  const parsedText = objects.flatMap((o) => (typeof o.text === "string" && (isMarkdown(o) || (o.type === "mrkdwn" && o.verbatim !== true)) ? [o.text] : []))
  // A stream's other chunks, such as a task's title and details, also show text by rules scro cannot tell.
  const chunks = isList(args.chunks) ? args.chunks.filter((chunk) => !isObject(chunk) || chunk.type !== "blocks").flatMap(stringsOf) : []
  const markdown = [args.markdown_text, args.initial_comment, ...chunks].filter((value) => typeof value === "string")
  if ([...parsedText, ...markdown].some((text) => plainMention.test(text))) return true

  const linksNames = !["", "false", "none"].includes(textArgument(args, "link_names") ?? "")
  // `parse` defaults to `client` on `chat.update` and to `none` elsewhere.
  const parse = textArgument(args, "parse") ?? (method === "chat.update" ? "client" : "none")
  if (!linksNames && parse === "none") return false
  const outside = [args.text, args.attachments, args.unfurled_attachments].flatMap((value) => (value === undefined ? [] : stringsOf(value)))
  const linked = linksNames ? [...outside, ...parsedText] : outside
  return linked.some((text) => (linksNames ? anyMention : plainMention).test(text))
}

// ---------------------------------------------------------------- rendering

const jsonOf = (value: Json): string => Result.getOrElse(canonicalJson(value), () => "")

const link = (label: string, url: string): string => (label === "" || label === url ? url : url === "" ? label : `${label} ⟨${url}⟩`)

/** A date as Slack shows it: the format, whose text around the `{…}` parts readers see as is, then what clients that cannot format it show. */
const date = (timestamp: string, format: string, url: string, fallback: string): string =>
  `${link(`${format === "" ? "" : `${format} `}(${timeWords(timestamp)})`, url)}${fallback === "" ? "" : ` (or, where dates do not show: ${fallback})`}`

/** Members that only style or identify a part, which readers do not see and which change nothing they do. */
const styling: ReadonlySet<string> = new Set([
  "type", "action_id", "block_id", "border", "color", "column_settings", "emoji", "expand", "focus_on_load", "id", "image_height", "image_width",
  "indent", "mrkdwn_in", "offset", "optional", "short", "style", "verbatim",
])

class Renderer {
  readonly unshown = new Set<string>()
  constructor(readonly nameOf: SlackNameOf) {}

  mention(sigil: "@" | "#", id: string): string {
    const name = this.nameOf(id)
    return name === undefined ? `${sigil}${id}` : `${sigil}${name}`
  }

  mrkdwn(text: string): string {
    return text
      .replace(/<([^<>\n]+)>/g, (_whole, inner: string) => {
        const bar = inner.indexOf("|")
        const target = bar < 0 ? inner : inner.slice(0, bar)
        const label = bar < 0 ? "" : inner.slice(bar + 1)
        if (target.startsWith("@")) return this.mention("@", target.slice(1))
        if (target.startsWith("#")) return this.mention("#", target.slice(1))
        if (target.startsWith("!date^")) {
          const [, timestamp = "", format = "", ...url] = target.split("^")
          return date(timestamp, format, url.join("^"), label)
        }
        if (target.startsWith("!subteam^")) return this.mention("@", target.slice("!subteam^".length))
        if (target.startsWith("!")) return `@${target.slice(1)}`
        return link(label, target)
      })
      .replaceAll("&lt;", "<")
      .replaceAll("&gt;", ">")
      .replaceAll("&amp;", "&")
  }

  /** Names every member of `object` outside `shown` as not shown. */
  rest(path: string, object: JsonObject, shown: ReadonlyArray<string>): void {
    for (const key of Object.keys(object)) if (!shown.includes(key) && !styling.has(key)) this.unshown.add(`${path}.${key}`)
  }

  /** A member scro expects to be a string. */
  field(path: string, object: JsonObject, key: string): string {
    const value = object[key]
    if (value === undefined || typeof value === "string") return value ?? ""
    this.unshown.add(`${path}.${key}`)
    return ""
  }

  /** A text object, or a plain string where Slack takes one. */
  text(path: string, value: Json | undefined): string {
    if (value === undefined) return ""
    if (typeof value === "string") return this.mrkdwn(value)
    if (!isObject(value) || typeof value.text !== "string" || (value.type !== "mrkdwn" && value.type !== "plain_text")) {
      this.unshown.add(path)
      return ""
    }
    this.rest(path, value, ["text"])
    return value.type === "mrkdwn" ? this.mrkdwn(value.text) : value.text
  }

  list(path: string, value: Json | undefined, each: (path: string, item: JsonObject) => string): ReadonlyArray<string> {
    if (value === undefined) return []
    if (!isList(value)) {
      this.unshown.add(path)
      return []
    }
    return value.flatMap((item) => {
      if (isObject(item)) return [each(path, item)]
      this.unshown.add(path)
      return []
    })
  }

  image(path: string, object: JsonObject): string {
    const file = object.slack_file
    const [only, second] = isObject(file) ? Object.values(file) : []
    const named = file === undefined ? "" : typeof only === "string" && second === undefined ? only : jsonOf(file)
    const address = [named, this.field(path, object, "image_url")].filter((part) => part !== "").join(" and ")
    this.rest(path, object, ["image_url", "slack_file", "alt_text", "title"])
    return lines([this.text(`${path}.title`, object.title), `Image: ${link(this.field(path, object, "alt_text"), address)}`])
  }

  /** A button, a menu or another interactive element. */
  element(path: string, object: JsonObject): string {
    if (object.type === "image") return this.image(`${path}.image`, object)
    if (object.type === "mrkdwn" || object.type === "plain_text") return this.text(path, object)
    if (object.type === "button" || object.type === "workflow_button") {
      const at = `${path}.${object.type}`
      this.rest(at, object, ["text", "url", "accessibility_label"])
      const spoken = this.field(at, object, "accessibility_label")
      return `[${link(this.text(`${at}.text`, object.text), this.field(at, object, "url"))}${spoken === "" ? "" : `, read aloud as ${JSON.stringify(spoken)}`}]`
    }
    const kind = typeof object.type === "string" ? object.type : "element"
    this.rest(`${path}.${kind}`, object, ["placeholder"])
    return `[${lines([kind, this.text(`${path}.${kind}.placeholder`, object.placeholder)]).replaceAll("\n", ": ")}]`
  }

  richText(path: string, object: JsonObject): string {
    const at = `${path}.${typeof object.type === "string" ? object.type : "element"}`
    switch (object.type) {
      case "rich_text_section":
      case "rich_text_preformatted":
      case "rich_text_quote":
      case "rich_text_list": {
        this.rest(at, object, ["elements", "language"])
        const parts = this.list(at, object.elements, (p, item) => this.richText(p, item))
        if (object.type === "rich_text_list") return parts.map((part) => `• ${part}`).join("\n")
        return object.type === "rich_text_quote" ? `> ${parts.join("")}` : parts.join("")
      }
      case "text":
        this.rest(at, object, ["text"])
        return this.field(at, object, "text")
      case "link":
        this.rest(at, object, ["text", "url", "unsafe"])
        return link(this.field(at, object, "text"), this.field(at, object, "url"))
      case "user":
        this.rest(at, object, ["user_id"])
        return this.mention("@", this.field(at, object, "user_id"))
      case "usergroup":
        this.rest(at, object, ["usergroup_id"])
        return this.mention("@", this.field(at, object, "usergroup_id"))
      case "channel":
        this.rest(at, object, ["channel_id"])
        return this.mention("#", this.field(at, object, "channel_id"))
      case "broadcast":
        this.rest(at, object, ["range"])
        return `@${this.field(at, object, "range")}`
      case "emoji":
        this.rest(at, object, ["name", "unicode"])
        return `:${this.field(at, object, "name")}:${object.unicode === undefined ? "" : ` (${this.field(at, object, "unicode")})`}`
      case "date":
        this.rest(at, object, ["fallback", "url", "timestamp", "format"])
        return date(typeof object.timestamp === "string" ? object.timestamp : jsonOf(object.timestamp ?? null), this.field(at, object, "format"), this.field(at, object, "url"), this.field(at, object, "fallback"))
      default:
        this.unshown.add(at)
        return ""
    }
  }

  block(path: string, object: JsonObject): string {
    const at = `${path}.${typeof object.type === "string" ? object.type : "block"}`
    switch (object.type) {
      case "header":
        this.rest(at, object, ["text"])
        return this.text(`${at}.text`, object.text)
      case "section":
        this.rest(at, object, ["text", "fields", "accessory"])
        return lines([
          this.text(`${at}.text`, object.text),
          ...this.list(`${at}.fields`, object.fields, (p, item) => this.text(p, item)),
          ...(isObject(object.accessory) ? [this.element(`${at}.accessory`, object.accessory)] : []),
        ])
      case "context":
      case "actions":
      case "context_actions":
        this.rest(at, object, ["elements"])
        return this.list(at, object.elements, (p, item) => this.element(p, item)).join("  ")
      case "divider":
        this.rest(at, object, [])
        return "———"
      case "image":
        return this.image(at, object)
      case "markdown":
        this.rest(at, object, ["text"])
        return this.field(at, object, "text")
      case "rich_text":
        this.rest(at, object, ["elements"])
        return lines(this.list(at, object.elements, (p, item) => this.richText(p, item)))
      case "video":
        this.rest(at, object, ["title", "title_url", "video_url", "description", "alt_text", "author_name", "provider_name"])
        return lines([
          `Video: ${link(this.text(`${at}.title`, object.title), this.field(at, object, "video_url"))}`,
          this.field(at, object, "title_url"),
          this.text(`${at}.description`, object.description),
          this.field(at, object, "alt_text"),
          this.field(at, object, "author_name"),
          this.field(at, object, "provider_name"),
        ])
      case "input":
        this.rest(at, object, ["label", "element", "hint"])
        return lines([
          this.text(`${at}.label`, object.label),
          ...(isObject(object.element) ? [this.element(`${at}.element`, object.element)] : []),
          this.text(`${at}.hint`, object.hint),
        ])
      case "table":
        this.rest(at, object, ["rows"])
        return isList(object.rows)
          ? lines(
              object.rows.map((row) =>
                this.list(`${at}.rows`, row, (p, cell) => {
                  if (cell.type === "raw_text") return this.field(p, cell, "text")
                  if (cell.type === "rich_text") return this.block(p, cell)
                  this.unshown.add(p)
                  return ""
                }).join(" | "),
              ),
            )
          : ""
      default:
        this.unshown.add(at)
        return ""
    }
  }

  blocks(path: string, value: Json | undefined): string {
    return this.list(path, value, (p, item) => this.block(p, item)).filter((text) => text !== "").join("\n\n")
  }

  attachment(path: string, object: JsonObject): string {
    this.rest(path, object, [
      "fallback", "pretext", "author_name", "author_link", "author_icon", "title", "title_link", "text", "fields", "image_url", "thumb_url", "footer", "footer_icon", "ts", "blocks",
    ])
    const prefixed = (label: string, key: string) => {
      const value = this.field(path, object, key)
      return value === "" ? "" : `${label}: ${value}`
    }
    const shown = lines([
      this.text(`${path}.pretext`, object.pretext),
      link(this.field(path, object, "author_name"), this.field(path, object, "author_link")),
      link(this.text(`${path}.title`, object.title), this.field(path, object, "title_link")),
      this.text(`${path}.text`, object.text),
      ...this.list(`${path}.fields`, object.fields, (p, item) => {
        this.rest(p, item, ["title", "value"])
        return `${this.field(p, item, "title")}: ${this.text(`${p}.value`, item.value)}`
      }),
      this.blocks(`${path}.blocks`, object.blocks),
      prefixed("Image", "image_url"),
      prefixed("Image", "thumb_url"),
      prefixed("Author image", "author_icon"),
      this.field(path, object, "footer"),
      prefixed("Footer image", "footer_icon"),
      object.ts === undefined ? "" : `Time ${typeof object.ts === "string" ? object.ts : jsonOf(object.ts)}`,
    ])
    const fallback = this.field(path, object, "fallback")
    return fallback === "" || shown.includes(fallback) ? shown : lines([shown, `Shown where attachments are not: ${this.mrkdwn(fallback)}`])
  }

  attachments(path: string, value: Json | undefined): string {
    return this.list(path, value, (p, item) => this.attachment(p, item)).filter((text) => text !== "").join("\n\n")
  }

  chunk(path: string, object: JsonObject): string {
    const at = `${path}.${typeof object.type === "string" ? object.type : "chunk"}`
    switch (object.type) {
      case "markdown_text":
        this.rest(at, object, ["text"])
        return this.field(at, object, "text")
      case "plan_update":
        this.rest(at, object, ["title"])
        return this.field(at, object, "title")
      case "task_update":
        this.rest(at, object, ["title", "status", "details", "output", "sources"])
        return lines([
          `Task: ${this.field(at, object, "title")} (${this.field(at, object, "status")})`,
          this.field(at, object, "details"),
          this.field(at, object, "output"),
          ...this.list(`${at}.sources`, object.sources, (p, item) => {
            this.rest(p, item, ["text", "url"])
            return link(this.field(p, item, "text"), this.field(p, item, "url"))
          }),
        ])
      case "blocks":
        this.rest(at, object, ["blocks"])
        return this.blocks(`${at}.blocks`, object.blocks)
      default:
        this.unshown.add(at)
        return ""
    }
  }

  previews(value: Json | undefined): string {
    if (value === undefined) return ""
    if (!isObject(value)) {
      this.unshown.add("unfurls")
      return ""
    }
    return Object.entries(value)
      .map(([url, preview]) => {
        if (isObject(preview)) return lines([`${url}:`, this.attachment("unfurls", preview)])
        this.unshown.add("unfurls")
        return `${url}:`
      })
      .join("\n\n")
  }
}

const lines = (parts: ReadonlyArray<string>): string => parts.filter((part) => part !== "").join("\n")

const holds = (value: Json | undefined): boolean => value !== undefined && value !== "" && !(isList(value) && value.length === 0)

/** The arguments `renderSlackMessage` shows or names as not shown. */
export const slackMessageArguments: ReadonlyArray<string> = messageArguments

/** Renders a message's arguments as its readers see them. */
export const renderSlackMessage = (args: SlackArguments, nameOf: SlackNameOf): SlackMessage => {
  const renderer = new Renderer(nameOf)
  const string = (name: string) => textArgument(args, name) ?? ""
  const text = renderer.mrkdwn(string("text"))
  const body = lines([
    renderer.blocks("blocks", args.blocks || undefined),
    string("markdown_text"),
    renderer.list("chunks", args.chunks || undefined, (path, item) => renderer.chunk(path, item)).join("\n"),
    renderer.mrkdwn(string("initial_comment")),
  ])
  // Slack renders these in place of `text`, which then shows only in the notification.
  const replaced = holds(args.blocks) || holds(args.markdown_text) || holds(args.chunks)
  const parts: ReadonlyArray<SlackMessagePart> = [
    { key: "message", label: "Message", text: replaced ? body : lines([text, body]) },
    { key: "attachments", label: "Attachments", text: lines([renderer.attachments("attachments", args.attachments || undefined), renderer.attachments("unfurled_attachments", args.unfurled_attachments || undefined)]) },
    { key: "previews", label: "Link previews", text: renderer.previews(args.unfurls || undefined) },
    { key: "notification", label: "Notification text", text: replaced && text !== body ? text : "" },
  ]
  return {
    parts: parts.filter((part) => part.text !== "").map((part) => ({ ...part, text: revealInvisible(part.text) })),
    unshown: [...renderer.unshown].sort(),
  }
}

/** The ids of the people and channels a message mentions, in reading order. */
export const slackMentions = (args: SlackArguments): ReadonlyArray<string> => {
  const seen = new Set<string>()
  renderSlackMessage(args, (id) => {
    seen.add(id)
    return undefined
  })
  return [...seen]
}
