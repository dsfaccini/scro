/**
 * The AWS deny vectors (`proxy/docs/testdata/aws_denies.json`), read in place.
 * `accepts` mirrors the proxy process's `checkAWSDeny`
 * (`proxy/internal/gate/awsdeny.go`) and gives every case its verdict; each
 * accepted case is exactly the body `answers.ts` writes, and every body
 * `answers.ts` writes for any case's status and message, on every protocol,
 * as a deny and as the ask refusal, is accepted.
 */
import { readFileSync } from "node:fs"
import { type DenyShape, parseCanonicalJson } from "@scro/core"
import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import {
  approvalPendingCode,
  denyAnswer,
  type ErrorTemplate,
  errorTemplateOf,
  maxMessageLength,
  templateDeny,
} from "./answers"

const vectors = new URL("../../../../../../proxy/docs/testdata/aws_denies.json", import.meta.url)

const Shape = { name: Schema.String, host: Schema.String, status: Schema.Int, content_type: Schema.String, body: Schema.String }
const File = Schema.fromJsonString(
  Schema.Struct({
    request_id: Schema.String,
    accepted: Schema.Array(Schema.Struct({ ...Shape, code: Schema.String, message: Schema.String })),
    refused: Schema.Array(Schema.Struct({ ...Shape, why: Schema.String })),
  }),
)
const file = Schema.decodeUnknownSync(File)(readFileSync(vectors, "utf8"))
const requestId = file.request_id

/** The vectors' hosts by service model: the S3 hosts, else the first label. */
const serviceModelOf = (host: string): string => {
  const labels = host.split(".")
  return labels.includes("s3") ? "s3" : (labels[0] ?? "")
}

const templateOf = (host: string): ErrorTemplate => {
  const template = errorTemplateOf(serviceModelOf(host))
  if (template === undefined) throw new Error(`${host}: no error template`)
  return template
}

/** One host per protocol, and both query rows. */
const hosts = [
  "iam.amazonaws.com",
  "sts.eu-west-1.amazonaws.com",
  "ec2.us-east-1.amazonaws.com",
  "secretsmanager.us-east-1.amazonaws.com",
  "servicequotas.us-east-1.amazonaws.com",
  "bedrock-runtime.us-east-1.amazonaws.com",
  "my-bucket.s3.eu-west-1.amazonaws.com",
]

/** The XML message text with only the three entities, decoded; `undefined` for any other `&`, or a raw `<` or `>`. */
const xmlDecode = (text: string): string | undefined => {
  if (/[<>]/.test(text) || /&(?!amp;|lt;|gt;)/.test(text)) return undefined
  return text.replace(/&(amp|lt|gt);/g, (_, e: string) => (e === "amp" ? "&" : e === "lt" ? "<" : ">"))
}

const between = (body: string, prefix: string, suffix: string): string | undefined =>
  body.startsWith(prefix) && body.endsWith(suffix) && body.length >= prefix.length + suffix.length
    ? body.slice(prefix.length, body.length - suffix.length)
    : undefined

/** The decoded message of an XML body: `prefix`, a code, the message, then `</Message>` and `suffix`; or `undefined`. */
const xmlMessage = (body: string, prefix: string, suffix: string, code: string): string | undefined => {
  if (!body.startsWith(prefix)) return undefined
  const rest = body.slice(prefix.length)
  for (const c of [code, approvalPendingCode]) {
    const text = between(rest, `${c}</Code><Message>`, `</Message>${suffix}`)
    if (text !== undefined) return xmlDecode(text)
  }
  return undefined
}

/** The message of a strict JSON object of exactly `__type`, one of the two codes, and `message`, or `undefined`. */
const jsonMessage = (body: string, code: string): string | undefined => {
  const parsed = parseCanonicalJson(body)
  if (Result.isFailure(parsed)) return undefined
  const decoded = Schema.decodeUnknownResult(Schema.Struct({ __type: Schema.String, message: Schema.String }), {
    onExcessProperty: "error",
  })(parsed.success)
  if (Result.isFailure(decoded)) return undefined
  const { __type, message } = decoded.success
  return __type === code || __type === approvalPendingCode ? message : undefined
}

/** Why the proxy process refuses `deny` for a call on `host`, or `undefined` when it accepts it. */
const refusal = (host: string, deny: Pick<DenyShape, "status" | "content_type" | "body">): string | undefined => {
  const { status, content_type, body } = deny
  if (status < 400 || status > 499 || status === 429) return `status ${status}`
  if (new TextEncoder().encode(body).length > 64 * 1024) return "body over 64 KiB"
  const template = templateOf(host)
  let want: string
  let message: string | undefined
  switch (template.protocol) {
    case "query":
      want = "text/xml"
      message = xmlMessage(
        body,
        `<ErrorResponse xmlns="${template.xmlNamespace}"><Error><Type>Sender</Type><Code>`,
        `</Error><RequestId>${requestId}</RequestId></ErrorResponse>`,
        "AccessDenied",
      )
      break
    case "ec2":
      want = "text/xml"
      message = xmlMessage(
        body,
        "<Response><Errors><Error><Code>",
        `</Error></Errors><RequestID>${requestId}</RequestID></Response>`,
        "AccessDenied",
      )
      break
    case "rest-xml":
      want = "application/xml"
      message = xmlMessage(body, "<Error><Code>", `<RequestId>${requestId}</RequestId></Error>`, "AccessDenied")
      break
    case "json":
      want = `application/x-amz-json-${template.jsonVersion}`
      message = jsonMessage(body, "AccessDeniedException")
      break
    case "rest-json":
      want = "application/json"
      message = jsonMessage(body, "AccessDeniedException")
      break
  }
  if (content_type !== want) return `content_type is not ${want}`
  if (message === undefined) return "not the template"
  const length = [...message].length
  if (length < 1 || length > maxMessageLength) return `message of ${length} code points`
  if (/[^\P{Cc}\n]/u.test(message)) return "control character"
  return undefined
}

/** A case's message as a module input: the JSON message, or the XML message text raw, or the whole body. */
const inputMessage = (body: string): string => {
  const parsed = parseCanonicalJson(body)
  if (Result.isSuccess(parsed)) {
    const decoded = Schema.decodeUnknownResult(Schema.Struct({ message: Schema.String }))(parsed.success)
    if (Result.isSuccess(decoded)) return decoded.success.message
  }
  const xml = /<Message>([\s\S]*)<\/Message>/.exec(body)
  return xml?.[1] ?? body
}

describe("aws_denies.json", () => {
  it("the mirrored checker gives every case its verdict", () => {
    for (const c of file.accepted) assert.strictEqual(refusal(c.host, c), undefined, c.name)
    for (const c of file.refused) assert.notStrictEqual(refusal(c.host, c), undefined, `${c.name}: ${c.why}`)
  })

  it("each accepted case is the body answers.ts writes", () => {
    for (const c of file.accepted) {
      const signing = { service: "unused", region: "unused", service_model: serviceModelOf(c.host) }
      const answer = denyAnswer(
        { requestId, method: "POST", url: `https://${c.host}/`, body: new Uint8Array(), signing },
        { status: c.status, message: c.message, pendingApproval: c.code === approvalPendingCode },
      )
      assert.deepStrictEqual(
        answer,
        { decision: "deny", status: c.status, content_type: c.content_type, body: c.body },
        c.name,
      )
    }
  })

  it("every case's status and message, on every protocol, as a deny and as the ask refusal, is accepted", () => {
    for (const c of [...file.accepted, ...file.refused]) {
      for (const host of hosts) {
        for (const pendingApproval of [false, true]) {
          const answer = templateDeny({
            template: templateOf(host),
            requestId,
            status: c.status,
            message: inputMessage(c.body),
            pendingApproval,
          })
          assert.strictEqual(refusal(host, answer), undefined, `${c.name} on ${host}`)
        }
      }
    }
  })
})

describe("templateDeny", () => {
  const answer = (host: string, message: string, status = 403, pendingApproval = false) =>
    templateDeny({ template: templateOf(host), requestId, status, message, pendingApproval })

  it("pairs the deny code with the protocol and gives the ask refusal its own", () => {
    assert.include(answer("iam.amazonaws.com", "x").body, "<Code>AccessDenied</Code>")
    assert.include(answer("ec2.us-east-1.amazonaws.com", "x").body, "<Code>AccessDenied</Code>")
    assert.include(answer("my-bucket.s3.eu-west-1.amazonaws.com", "x").body, "<Code>AccessDenied</Code>")
    assert.include(answer("ssm.eu-west-1.amazonaws.com", "x").body, `"__type":"AccessDeniedException"`)
    assert.include(answer("servicequotas.us-east-1.amazonaws.com", "x").body, `"__type":"AccessDeniedException"`)
    assert.include(answer("bedrock.us-west-2.amazonaws.com", "x").body, `"__type":"AccessDeniedException"`)
    for (const host of hosts) assert.include(answer(host, "x", 403, true).body, approvalPendingCode)
  })

  it("maps 429 and every status outside 400 to 499 to 403, and keeps 409", () => {
    for (const status of [200, 399, 429, 500, 503, 599]) assert.strictEqual(answer("iam.amazonaws.com", "x", status).status, 403)
    assert.strictEqual(answer("iam.amazonaws.com", "x", 409).status, 409)
  })

  it("keeps quotes raw and escapes only &, < and > in XML", () => {
    assert.include(answer("s3.us-east-1.amazonaws.com", `say "it's" a & <b>`).body, `say "it's" a &amp; &lt;b&gt;`)
  })

  it("drops every control character but LF: C0, DEL and C1", () => {
    const message = "a\u0000\tb\r\nc\u007fd\u0080\u0085\u009fe"
    assert.include(answer("s3.us-east-1.amazonaws.com", message).body, "<Message>ab\ncde</Message>")
    assert.include(answer("bedrock-runtime.us-east-1.amazonaws.com", message).body, `"message":"ab\\ncde"`)
  })

  it("cuts a message to 4096 code points before escaping, so no entity is split", () => {
    const body = answer("iam.amazonaws.com", `${"ü".repeat(4095)}&&&`).body
    assert.include(body, `${"ü".repeat(4095)}&amp;</Message>`)
    assert.strictEqual(refusal("iam.amazonaws.com", answer("iam.amazonaws.com", "😀".repeat(5000))), undefined)
  })

  it("never writes an empty message", () => {
    for (const message of ["", "\u0000\u0085"]) {
      assert.include(answer("s3.us-east-1.amazonaws.com", message).body, "<Message>scro: denied the request</Message>")
    }
  })

  it("replaces a lone surrogate", () => {
    assert.strictEqual(refusal("bedrock-runtime.us-east-1.amazonaws.com", answer("bedrock-runtime.us-east-1.amazonaws.com", "a\ud800b")), undefined)
  })
})

describe("denyAnswer", () => {
  it("fails closed with a plain-text deny when the call names no known service model", () => {
    const request = { requestId, method: "POST", url: "https://example.com/", body: new Uint8Array() }
    for (const signing of [null, { service: "x", region: "us-east-1", service_model: "x" }]) {
      const answer = denyAnswer({ ...request, signing }, { status: 403, message: "scro: no", pendingApproval: false })
      assert.strictEqual(answer.content_type, "text/plain; charset=utf-8")
    }
  })
})
