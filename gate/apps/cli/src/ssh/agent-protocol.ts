/**
 * The ssh-agent protocol (draft-ietf-sshm-ssh-agent) as scro's SSH agent
 * speaks it: it lists keys, takes `session-bind@openssh.com`, and passes a
 * signature request on. Pure: no I/O.
 */

export const agentMessage = {
  failure: 5,
  success: 6,
  requestIdentities: 11,
  identitiesAnswer: 12,
  signRequest: 13,
  signResponse: 14,
  extension: 27,
} as const

/** OpenSSH's own bound on one agent message. */
export const maxAgentFrame = 256 * 1024

export const sessionBindExtension = "session-bind@openssh.com"
/** scro's own extensions, for `scro ssh status` and `scro ssh dial`. */
export const statusExtension = "status@scro.agent"
export const dialExtension = "dial@scro.agent"

/** One `session-bind@openssh.com`, as `POST /v1/sign` takes it: bytes in base64. */
export interface SessionBind {
  readonly host_key: string
  readonly session_id: string
  readonly signature: string
  readonly is_forwarding: boolean
}

export type AgentRequest =
  | { readonly _tag: "Identities" }
  | { readonly _tag: "Sign"; readonly keyBlob: Buffer; readonly data: Buffer; readonly flags: number }
  | { readonly _tag: "Bind"; readonly bind: SessionBind }
  /** A `session-bind` scro cannot read: the connection must sign nothing after it. */
  | { readonly _tag: "BadBind" }
  | { readonly _tag: "Status" }
  | { readonly _tag: "Dial"; readonly payload: Buffer }
  /** Anything else, such as adding, removing or locking keys. */
  | { readonly _tag: "Unsupported" }

class Fields {
  private at = 0
  private bad = false
  constructor(private readonly bytes: Buffer) {}

  uint32(): number {
    if (this.bytes.length - this.at < 4) {
      this.bad = true
      return 0
    }
    const n = this.bytes.readUInt32BE(this.at)
    this.at += 4
    return n
  }

  string(): Buffer {
    const length = this.uint32()
    if (this.bad || this.bytes.length - this.at < length) {
      this.bad = true
      return Buffer.alloc(0)
    }
    const out = this.bytes.subarray(this.at, this.at + length)
    this.at += length
    return out
  }

  bool(): boolean {
    const b = this.bytes[this.at]
    this.at += 1
    if (b !== 0 && b !== 1) this.bad = true
    return b === 1
  }

  rest(): Buffer {
    const out = this.bytes.subarray(this.at)
    this.at = this.bytes.length
    return out
  }

  /** Whether every field was whole and no byte is left. */
  done(): boolean {
    return !this.bad && this.at === this.bytes.length
  }
}

const parseExtension = (fields: Fields): AgentRequest => {
  switch (fields.string().toString("latin1")) {
    case sessionBindExtension: {
      const bind = {
        host_key: fields.string().toString("base64"),
        session_id: fields.string().toString("base64"),
        signature: fields.string().toString("base64"),
        is_forwarding: fields.bool(),
      }
      return fields.done() ? { _tag: "Bind", bind } : { _tag: "BadBind" }
    }
    case statusExtension:
      return fields.done() ? { _tag: "Status" } : { _tag: "Unsupported" }
    case dialExtension:
      return { _tag: "Dial", payload: fields.rest() }
    default:
      return { _tag: "Unsupported" }
  }
}

/** Reads one message without its length prefix. */
export const parseAgentRequest = (message: Buffer): AgentRequest => {
  const fields = new Fields(message.subarray(1))
  switch (message[0]) {
    case agentMessage.requestIdentities:
      return fields.done() ? { _tag: "Identities" } : { _tag: "Unsupported" }
    case agentMessage.signRequest: {
      const keyBlob = fields.string()
      const data = fields.string()
      const flags = fields.uint32()
      return fields.done() ? { _tag: "Sign", keyBlob, data, flags } : { _tag: "Unsupported" }
    }
    case agentMessage.extension:
      return parseExtension(fields)
    default:
      return { _tag: "Unsupported" }
  }
}

const uint32 = (n: number): Buffer => {
  const out = Buffer.alloc(4)
  out.writeUInt32BE(n)
  return out
}

const sshString = (value: Buffer | string): Buffer => {
  const bytes = typeof value === "string" ? Buffer.from(value, "utf8") : value
  return Buffer.concat([uint32(bytes.length), bytes])
}

const frame = (type: number, ...parts: ReadonlyArray<Buffer>): Buffer => {
  const body = Buffer.concat([Buffer.from([type]), ...parts])
  return Buffer.concat([uint32(body.length), body])
}

export const failureFrame: Buffer = frame(agentMessage.failure)
export const successFrame: Buffer = frame(agentMessage.success)

export const identitiesFrame = (keys: ReadonlyArray<{ readonly blob: Buffer; readonly comment: string }>): Buffer =>
  frame(agentMessage.identitiesAnswer, uint32(keys.length), ...keys.flatMap((k) => [sshString(k.blob), sshString(k.comment)]))

export const signFrame = (signature: Buffer): Buffer => frame(agentMessage.signResponse, sshString(signature))

/** A success that carries JSON, which only scro's own extensions answer with. */
export const jsonFrame = (value: unknown): Buffer => frame(agentMessage.success, sshString(JSON.stringify(value)))

/** A request for one of scro's own extensions, with its length prefix. */
export const extensionFrame = (name: string, payload?: unknown): Buffer =>
  frame(agentMessage.extension, sshString(name), payload === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(payload), "utf8"))

/** The JSON text of a `jsonFrame` without its length prefix, or `undefined` for any other message. */
export const jsonOfMessage = (message: Buffer): string | undefined => {
  if (message[0] !== agentMessage.success) return undefined
  const fields = new Fields(message.subarray(1))
  const text = fields.string().toString("utf8")
  return fields.done() ? text : undefined
}

/** Splits a byte stream into messages without O(N^2) buffer copies. */
export class FrameReader {
  private readonly chunks: Array<Buffer> = []
  private totalLength = 0

  private peekUint32BE(): number {
    const first = this.chunks[0]
    if (first !== undefined && first.length >= 4) return first.readUInt32BE(0)
    const header = Buffer.allocUnsafe(4)
    let copied = 0
    for (const c of this.chunks) {
      const take = Math.min(4 - copied, c.length)
      c.copy(header, copied, 0, take)
      copied += take
      if (copied === 4) break
    }
    return header.readUInt32BE(0)
  }

  private consume(n: number): Buffer {
    const first = this.chunks[0]
    if (first !== undefined && first.length >= n) {
      const out = first.subarray(0, n)
      if (first.length === n) this.chunks.shift()
      else this.chunks[0] = first.subarray(n)
      this.totalLength -= n
      return out
    }
    const out = Buffer.allocUnsafe(n)
    let copied = 0
    while (copied < n) {
      const head = this.chunks[0]
      if (head === undefined) break
      const take = Math.min(n - copied, head.length)
      head.copy(out, copied, 0, take)
      copied += take
      if (take === head.length) this.chunks.shift()
      else this.chunks[0] = head.subarray(take)
    }
    this.totalLength -= copied
    return out
  }

  /** The whole messages `chunk` completes, or `undefined` once a length is zero or over the bound. */
  push(chunk: Buffer): ReadonlyArray<Buffer> | undefined {
    if (chunk.length > 0) {
      this.chunks.push(chunk)
      this.totalLength += chunk.length
    }
    const out: Array<Buffer> = []
    while (this.totalLength >= 4) {
      const length = this.peekUint32BE()
      if (length === 0 || length > maxAgentFrame) return undefined
      if (this.totalLength < 4 + length) break
      this.consume(4)
      out.push(this.consume(length))
    }
    return out
  }
}
