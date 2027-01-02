/**
 * scro's SSH agent: an `SSH_AUTH_SOCK` whose keys live in the vault. It holds
 * no key. It passes the login an SSH client wants signed to the SSH broker,
 * with the sessions the client bound to the connection, and the broker signs
 * after the person approved.
 *
 * It runs as the person's own user, in a directory only that user can open,
 * and uses the machine token the user's other tools use. A session of `scro
 * run` gets an agent of its own, with the session's narrower credentials.
 */
import { chmod, lstat, mkdir, rename, rm } from "node:fs/promises"
import { connect, createServer, type Server, type Socket } from "node:net"
import { dirname } from "node:path"
import { shownPeerHint } from "@scro/core/ssh"
import { Option, Schema } from "effect"
import packageJson from "../../package.json" with { type: "json" }
import {
  dialExtension,
  extensionFrame,
  failureFrame,
  FrameReader,
  identitiesFrame,
  jsonFrame,
  jsonOfMessage,
  parseAgentRequest,
  type SessionBind,
  signFrame,
  statusExtension,
  successFrame,
} from "./agent-protocol"
import { type BrokerEndpoint, type BrokerRefusal, callSshBroker, IdentitiesReply, SignReply, signTimeoutMillis, type SshIdentity } from "./broker-client"
import { commandOf, parentPid, peerPid, sshDestination } from "./peer"

/** A login through one forwarded agent is bound twice; more hops than this, scro does not follow. */
const maxBinds = 4
const maxConnections = 64
const maxQueuedFrames = 64
const maxQueuedBytes = 1024 * 1024
const maxRefusals = 32
/** How long a login waits before its terminal says that it does. */
const waitingNoticeMillis = 1_500
const ownerCheckMillis = 10_000
const maxHintLength = 400

/** OpenSSH prints a key's comment when its agent refuses to sign, so the comment says where the reason is. */
const refusalAdvice = "(if refused, run: scro ssh status)"

/** Something a login's terminal should hear. */
export const SshNotice = Schema.Struct({
  kind: Schema.Literals(["waiting", "refused"]),
  at: Schema.String,
  code: Schema.String,
  message: Schema.String,
})
export type SshNotice = typeof SshNotice.Type

export const SshAgentStatus = Schema.Struct({
  version: Schema.String,
  pid: Schema.Int,
  /** The latest refusals, newest last. */
  refusals: Schema.Array(SshNotice),
})
export type SshAgentStatus = typeof SshAgentStatus.Type

/** What `scro ssh dial` says of the connection it opens. */
const DialRegistration = Schema.Struct({ host: Schema.String, port: Schema.Int })

interface Dial {
  readonly socket: Socket
  /** The `ssh` process that started it, when the runtime can tell. */
  readonly client: number | undefined
  readonly host: string
  readonly port: number
}

export interface SshAgentOptions {
  readonly socketPath: string
  /** Read on each call, so a renewed machine token needs no restart. */
  readonly endpoint: () => Promise<BrokerEndpoint | string>
  readonly onRefusal?: (notice: SshNotice) => void
  /** Told the vault's keys each time a client lists them. */
  readonly onIdentities?: (keys: ReadonlyArray<SshIdentity>) => void
}

export interface RunningSshAgent {
  readonly socketPath: string
  /** Settles when another agent took the socket over. */
  readonly replaced: Promise<void>
  readonly close: () => Promise<void>
}

/** Starts the agent on `socketPath`, in place of one that stopped or that an older CLI runs. */
export const startSshAgent = async (options: SshAgentOptions): Promise<RunningSshAgent> => {
  const refusals: Array<SshNotice> = []
  const dials = new Set<Dial>()
  const clients = new Set<Socket>()

  /** Tells the terminal of the login by `pid`, or every open one when no process id is known. */
  const tell = (pid: number | undefined, notice: SshNotice) => {
    for (const dial of dials) {
      if (dial.socket.destroyed) {
        dials.delete(dial)
        continue
      }
      if (pid === undefined || dial.client === undefined || dial.client === pid) dial.socket.write(jsonFrame(notice))
    }
  }

  const refused = (pid: number | undefined, refusal: BrokerRefusal) => {
    const link = refusal.approval_url === undefined ? "" : ` ${refusal.approval_url}`
    const notice: SshNotice = { kind: "refused", at: new Date().toISOString(), code: refusal.code, message: `${refusal.message}${link}` }
    refusals.push(notice)
    if (refusals.length > maxRefusals) refusals.shift()
    options.onRefusal?.(notice)
    tell(pid, notice)
  }

  const serve = (socket: Socket) => {
    const reader = new FrameReader()
    const binds: Array<SessionBind> = []
    const gone = new AbortController()
    const pid = peerPid(socket).catch(() => undefined)
    let unbindable = false
    let dial: Dial | undefined
    /** Bounded queue processed one message at a time so a signature sees every bind before it. */
    const queue: Array<Buffer> = []
    let queuedBytes = 0
    let draining = false

    const identities = async (): Promise<Buffer> => {
      const endpoint = await options.endpoint()
      if (typeof endpoint === "string") {
        refused(await pid, { code: "no_machine_token", message: endpoint })
        return identitiesFrame([])
      }
      const reply = await callSshBroker(endpoint, "GET", "/v1/identities", IdentitiesReply, { signal: gone.signal })
      if (reply._tag === "Refused") {
        refused(await pid, reply)
        return identitiesFrame([])
      }
      options.onIdentities?.(reply.value.identities)
      return identitiesFrame(
        reply.value.identities.map((k) => ({ blob: Buffer.from(k.public_key_blob_b64, "base64"), comment: `${k.comment} ${refusalAdvice}` })),
      )
    }

    const sign = async (keyBlob: Buffer, data: Buffer, flags: number): Promise<Buffer> => {
      const client = await pid
      if (unbindable) {
        refused(client, { code: "bad_session_bind", message: "scro: the SSH client bound this connection in a way scro cannot check, so scro signs nothing on it" })
        return failureFrame
      }
      const endpoint = await options.endpoint()
      if (typeof endpoint === "string") {
        refused(client, { code: "no_machine_token", message: endpoint })
        return failureFrame
      }
      const command = client === undefined ? undefined : await commandOf(client)
      const hint = shownPeerHint("redacted_argv", command?.words.join(" "))?.slice(0, maxHintLength)
      const dialed = client === undefined ? undefined : [...dials].find((d) => d.client === client)
      const destination = dialed ?? sshDestination(command?.argv ?? [])
      const notice = setTimeout(
        () => tell(client, { kind: "waiting", at: new Date().toISOString(), code: "approval_pending", message: "scro: waiting for the person to approve this SSH login" }),
        waitingNoticeMillis,
      )
      const reply = await callSshBroker(endpoint, "POST", "/v1/sign", SignReply, {
        body: {
          public_key_blob_b64: keyBlob.toString("base64"),
          data_b64: data.toString("base64"),
          flags,
          session_binds: binds,
          ...(destination === undefined ? {} : { dial_host: destination.host }),
          ...(destination?.port === undefined ? {} : { dial_port: destination.port }),
          ...(hint === undefined ? {} : { peer_hint: hint }),
        },
        timeoutMillis: signTimeoutMillis,
        signal: gone.signal,
      }).finally(() => clearTimeout(notice))
      if (reply._tag === "Ok") return signFrame(Buffer.from(reply.value.signature_b64, "base64"))
      refused(client, reply)
      return failureFrame
    }

    const answer = async (message: Buffer): Promise<Buffer> => {
      const request = parseAgentRequest(message)
      switch (request._tag) {
        case "Identities":
          return identities()
        case "Sign":
          return sign(request.keyBlob, request.data, request.flags)
        case "Bind":
          if (unbindable || binds.length >= maxBinds) {
            unbindable = true
            return failureFrame
          }
          binds.push(request.bind)
          return successFrame
        case "BadBind":
          unbindable = true
          return failureFrame
        case "Status":
          return jsonFrame({ version: packageJson.version, pid: process.pid, refusals } satisfies SshAgentStatus)
        case "Dial": {
          const registration = Schema.decodeUnknownOption(Schema.fromJsonString(DialRegistration))(request.payload.toString("utf8"))
          if (Option.isNone(registration) || dial !== undefined) return failureFrame
          const own = await pid
          const client = own === undefined ? undefined : await parentPid(own)
          if (gone.signal.aborted || socket.destroyed) return failureFrame
          dial = { socket, client, host: registration.value.host.toLowerCase(), port: registration.value.port }
          dials.add(dial)
          return successFrame
        }
        case "Unsupported":
          return failureFrame
      }
    }

    const drain = async () => {
      draining = true
      try {
        while (queue.length > 0 && !gone.signal.aborted && !socket.destroyed) {
          const message = queue.shift()
          if (message === undefined) break
          queuedBytes = Math.max(0, queuedBytes - message.length)
          const reply = await answer(message).catch(() => failureFrame)
          if (!socket.destroyed) socket.write(reply)
        }
      } finally {
        draining = false
        if (!gone.signal.aborted && !socket.destroyed) socket.resume()
      }
    }

    socket.on("data", (chunk: Buffer) => {
      const messages = reader.push(chunk)
      if (messages === undefined) {
        socket.destroy()
        return
      }
      for (const message of messages) {
        if (queue.length >= maxQueuedFrames || queuedBytes + message.length > maxQueuedBytes) {
          socket.destroy()
          return
        }
        queue.push(message)
        queuedBytes += message.length
      }
      if (queue.length > 0 && !draining) {
        socket.pause()
        void drain()
      }
    })
    socket.on("error", () => socket.destroy())
    socket.on("close", () => {
      clients.delete(socket)
      if (dial !== undefined) dials.delete(dial)
      gone.abort()
    })
  }

  const server: Server = createServer((socket) => {
    clients.add(socket)
    serve(socket)
  })
  server.maxConnections = maxConnections

  // Bound beside the socket and renamed over it, so no client meets a moment without an agent.
  await mkdir(dirname(options.socketPath), { recursive: true, mode: 0o700 })
  await chmod(dirname(options.socketPath), 0o700)
  const own = `${options.socketPath}.${process.pid}`
  await rm(own, { force: true })
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(own, () => {
      server.removeListener("error", reject)
      resolve()
    })
  })
  await chmod(own, 0o600)
  const inode = (await lstat(own)).ino
  await rename(own, options.socketPath)

  const isOwner = async () => (await lstat(options.socketPath).catch(() => undefined))?.ino === inode
  let onReplaced: () => void = () => undefined
  const replaced = new Promise<void>((resolve) => {
    onReplaced = resolve
  })
  const ownerTimer = setInterval(() => {
    void isOwner().then((owner) => {
      if (!owner) onReplaced()
    })
  }, ownerCheckMillis)
  ownerTimer.unref()

  const close = async () => {
    clearInterval(ownerTimer)
    if (await isOwner()) await rm(options.socketPath, { force: true })
    for (const socket of clients) socket.destroy()
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }
  return { socketPath: options.socketPath, replaced, close }
}

/** Asks the agent at `socketPath` how it is, or `undefined` when none of scro's answers. */
export const readSshAgentStatus = (socketPath: string, timeoutMillis = 1_000): Promise<SshAgentStatus | undefined> =>
  new Promise((resolve) => {
    const socket = connect(socketPath)
    const reader = new FrameReader()
    const settle = (status: SshAgentStatus | undefined) => {
      clearTimeout(timer)
      socket.destroy()
      resolve(status)
    }
    const timer = setTimeout(() => settle(undefined), timeoutMillis)
    socket.on("error", () => settle(undefined))
    socket.on("close", () => settle(undefined))
    socket.on("connect", () => socket.write(extensionFrame(statusExtension)))
    socket.on("data", (chunk: Buffer) => {
      const messages = reader.push(chunk)
      const [message] = messages ?? []
      if (messages === undefined) settle(undefined)
      else if (message !== undefined) {
        const text = jsonOfMessage(message)
        settle(text === undefined ? undefined : Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(SshAgentStatus))(text)))
      }
    })
  })

/**
 * Tells the agent at `socketPath` which host this `scro ssh dial` opens, and
 * passes on what the agent says about the login until `stop` is called. With
 * no agent there, it says nothing.
 */
export const followSshAgent = (
  socketPath: string,
  dial: { readonly host: string; readonly port: number },
  onNotice: (notice: SshNotice) => void,
): { readonly ready: Promise<void>; readonly stop: () => void } => {
  const socket = connect(socketPath)
  const reader = new FrameReader()
  const ready = new Promise<void>((resolve) => {
    socket.on("connect", () => socket.write(extensionFrame(dialExtension, dial)))
    socket.on("error", () => {
      socket.destroy()
      resolve()
    })
    socket.on("close", () => resolve())
    socket.on("data", (chunk: Buffer) => {
      resolve()
      const messages = reader.push(chunk)
      if (messages === undefined) socket.destroy()
      for (const message of messages ?? []) {
        const text = jsonOfMessage(message)
        const notice = text === undefined ? Option.none() : Schema.decodeUnknownOption(Schema.fromJsonString(SshNotice))(text)
        if (Option.isSome(notice)) onNotice(notice.value)
      }
    })
  })
  return { ready, stop: () => socket.destroy() }
}
