/**
 * The loopback gateway's config file: `~/.config/scro/gateway.json`, or
 * `~/.config/scro/gateway.<agent id>.json` for `--agent ID`
 * (`docs/design/loopback-gateway.md` §4.4). Mode 0600, written atomically.
 * Holds `{ agent, base_url }` where `base_url` is
 * `http://localhost:<port>/scrogw_<secret>`.
 */
import { randomBytes } from "node:crypto"
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises"
import { createServer } from "node:net"
import { dirname, join } from "node:path"
import { Effect, Option, Schema } from "effect"
import { storedAgentIdShape } from "../keys/env-file"

export const gatewaySecretPrefix = "scrogw_"
const gatewaySecretShape = /^scrogw_[A-Za-z0-9_-]{16,128}$/

export const GatewayFileSchema = Schema.Struct({
  agent: Schema.String,
  base_url: Schema.String,
})
export type GatewayFile = typeof GatewayFileSchema.Type

export interface ParsedGatewayFile {
  readonly agent: string
  readonly port: number
  readonly secret: string
  readonly baseUrl: string
}

/** `~/.config/scro/gateway.json`, or `gateway.<agent id>.json` beside it for `--agent`. */
export const gatewayFilePath = (home: string, agent?: string): string =>
  agent === undefined ? join(home, ".config", "scro", "gateway.json") : join(home, ".config", "scro", `gateway.${agent.toLowerCase()}.json`)

/** Generates a fresh `scrogw_…` secret: 32 random bytes in base64url. */
export const newGatewaySecret = (): string => `${gatewaySecretPrefix}${randomBytes(32).toString("base64url")}`

/** Formats the gateway's base URL on `localhost` (required for macOS ATS `NSAllowsLocalNetworking`). */
export const formatGatewayBaseUrl = (port: number, secret: string): string => `http://localhost:${port}/${secret}`

/** Parses and validates a gateway file's JSON content. Returns `undefined` if malformed. */
export const parseGatewayFile = (raw: string): ParsedGatewayFile | undefined => {
  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(GatewayFileSchema))(raw)
  if (Option.isNone(decoded)) return undefined
  const { agent, base_url: baseUrl } = decoded.value
  if (!storedAgentIdShape.test(agent)) return undefined
  const parsed = URL.parse(baseUrl)
  if (parsed === null || parsed.protocol !== "http:" || parsed.hostname.toLowerCase() !== "localhost") return undefined
  const port = Number(parsed.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined
  const segments = parsed.pathname.split("/").filter((s) => s !== "")
  if (segments.length !== 1 || parsed.search !== "" || parsed.hash !== "") return undefined
  const secret = segments[0] ?? ""
  if (!gatewaySecretShape.test(secret)) return undefined
  return { agent: agent.toLowerCase(), port, secret, baseUrl: formatGatewayBaseUrl(port, secret) }
}

/** Reads and parses a gateway file, or `undefined` when missing or invalid. */
export const readGatewayFile = (path: string): Effect.Effect<ParsedGatewayFile | undefined> =>
  Effect.tryPromise(() => readFile(path, "utf8")).pipe(
    Effect.map((raw) => parseGatewayFile(raw)),
    Effect.orElseSucceed(() => undefined),
  )

/** Replaces `path` with the gateway JSON in one rename, readable only by its owner (mode 0600). */
export const writeGatewayFile = (path: string, data: GatewayFile): Effect.Effect<void, string> =>
  Effect.tryPromise({
    try: async () => {
      const dir = dirname(path)
      await mkdir(dir, { recursive: true, mode: 0o700 })
      const temp = join(dir, `.gateway.${process.pid}.${randomBytes(6).toString("hex")}`)
      const content = `${JSON.stringify(data, null, 2)}\n`
      try {
        await writeFile(temp, content, { mode: 0o600, flag: "wx" })
        await rename(temp, path)
      } catch (error) {
        await rm(temp, { force: true })
        throw error
      }
    },
    catch: (error) => (error instanceof Error ? error.message : String(error)),
  })

/** Picks a currently free TCP port on loopback (`127.0.0.1`, and `::1` when IPv6 is available). */
export const pickFreeLoopbackPort = (): Effect.Effect<number, string> =>
  Effect.tryPromise({
    try: async () => {
      const tryOnce = (): Promise<number | undefined> =>
        new Promise((resolve, reject) => {
          const ipv4 = createServer()
          ipv4.once("error", (error) => reject(error))
          ipv4.listen(0, "127.0.0.1", () => {
            const address = ipv4.address()
            const port = typeof address === "object" && address !== null ? address.port : 0
            if (port <= 0) {
              ipv4.close(() => reject(new Error("could not pick a free loopback port")))
              return
            }
            const ipv6 = createServer()
            const done = (selected: number | undefined) => {
              ipv6.close(() => {
                ipv4.close(() => resolve(selected))
              })
            }
            ipv6.once("error", (error: NodeJS.ErrnoException) => {
              if (error.code === "EAFNOSUPPORT" || error.code === "EADDRNOTAVAIL") {
                ipv4.close(() => resolve(port))
              } else if (error.code === "EADDRINUSE") {
                ipv4.close(() => resolve(undefined))
              } else {
                ipv4.close(() => reject(error))
              }
            })
            ipv6.listen(port, "::1", () => done(port))
          })
        })
      for (let attempt = 0; attempt < 10; attempt++) {
        const port = await tryOnce()
        if (port !== undefined) return port
      }
      throw new Error("could not pick a free loopback port on both 127.0.0.1 and ::1")
    },
    catch: (error) => (error instanceof Error ? error.message : String(error)),
  })
