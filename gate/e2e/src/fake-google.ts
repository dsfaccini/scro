/**
 * The fake Google of the proxy side (`proxy/e2e/fake-google/README.md`): a
 * Python HTTPS upstream for Google's token host and the Google host table's
 * hosts the gcp scenarios use. Its token endpoint mints access tokens only
 * for the world's Google root, its API hosts take only a token it minted, and
 * it records every request in `requests.jsonl`. Its uv environment also holds
 * the clients the scenarios run: google-genai and google-auth.
 */
import { type ChildProcess, spawn } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { run, waitFor } from "./processes"

/** What `fake-google` writes to `ready.json` once it listens. */
const Ready = Schema.Struct({
  address: Schema.String,
  ca_pem: Schema.String,
  hosts: Schema.Array(Schema.String),
  test_upstream: Schema.String,
  requests: Schema.String,
  world: Schema.String,
})

/** One line of `requests.jsonl`: no header value and no body. */
export const GoogleUpstreamRequest = Schema.Struct({
  host: Schema.String,
  method: Schema.String,
  /** The path without its query. */
  path: Schema.String,
  /** What the fake answered: `minted` and `not-the-root` on the token host, `vertex.generateContent`, `storage.public`, … */
  kind: Schema.String,
  /** Whether the request carried a token the fake minted. */
  authorized: Schema.Boolean,
  /** Whether the request carried an `Authorization` header at all. */
  has_authorization: Schema.Boolean,
  status: Schema.Int,
})
export type GoogleUpstreamRequest = typeof GoogleUpstreamRequest.Type

/** The members of `world.json` the scenarios read. */
const World = Schema.Struct({
  /** The vaulted Google root, an `authorized_user` file. */
  root: Schema.Struct({
    type: Schema.Literal("authorized_user"),
    client_id: Schema.String,
    client_secret: Schema.String,
    refresh_token: Schema.String,
  }),
  project: Schema.String,
  location: Schema.String,
  model: Schema.String,
  reply_text: Schema.String,
  objects: Schema.Record(Schema.String, Schema.String),
  public_buckets: Schema.Array(Schema.String),
})
export type GoogleWorld = typeof World.Type

const decodeLine = Schema.decodeUnknownSync(Schema.fromJsonString(GoogleUpstreamRequest))

/** The prefix of every access token the fake mints: `ya29.fake-1`, `ya29.fake-2`, … */
export const mintedTokenPrefix = "ya29.fake-"

export class FakeGoogle {
  private constructor(
    private readonly process: ChildProcess,
    /** The venv holding `fake-google` and `python` with google-genai. */
    readonly bin: string,
    /** `SCRO_PROXY_TEST_UPSTREAM`'s entries for the Google hosts. */
    readonly testUpstream: string,
    readonly caPem: string,
    private readonly requestsPath: string,
    /** The text of `world.json`, which holds the root. */
    readonly worldText: string,
    readonly world: GoogleWorld,
  ) {}

  /** Syncs the uv environment, then starts the fake in `dir` and waits for its `ready.json`. */
  static async start(input: { readonly proxyDir: string; readonly dir: string; readonly env: Readonly<Record<string, string>> }) {
    const project = join(input.proxyDir, "e2e", "fake-google")
    await run("uv", ["sync", "--locked", "--directory", project], { env: input.env, timeoutMs: 300_000 })
    const bin = join(project, ".venv", "bin")
    const child = spawn(join(bin, "fake-google"), ["--dir", input.dir], { stdio: ["ignore", "ignore", "inherit"] })
    const exited = new Promise<never>((_, reject) => child.once("exit", (code) => reject(new Error(`fake-google exited with ${code}`))))
    const readyPath = join(input.dir, "ready.json")
    const ready = await Promise.race([
      exited,
      waitFor("the fake Google", 30_000, () => (existsSync(readyPath) ? readFileSync(readyPath, "utf8") : undefined)),
    ])
    exited.catch(() => undefined)
    const r = Schema.decodeUnknownSync(Schema.fromJsonString(Ready))(ready)
    const worldText = readFileSync(r.world, "utf8")
    const world = Schema.decodeUnknownSync(Schema.fromJsonString(World))(worldText)
    return new FakeGoogle(child, bin, r.test_upstream, r.ca_pem, r.requests, worldText, world)
  }

  /** Every request the fake received, in order. */
  get requests(): ReadonlyArray<GoogleUpstreamRequest> {
    if (!existsSync(this.requestsPath)) return []
    return readFileSync(this.requestsPath, "utf8")
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => decodeLine(line))
  }

  /** The requests from index `mark` on. */
  since(mark: number): ReadonlyArray<GoogleUpstreamRequest> {
    return this.requests.slice(mark)
  }

  /** The requests from `mark` on that the fake answered as `kind`, such as `minted`. */
  kinds(kind: string, mark = 0): ReadonlyArray<GoogleUpstreamRequest> {
    return this.since(mark).filter((r) => r.kind === kind)
  }

  close(): Promise<void> {
    if (this.process.exitCode !== null || this.process.signalCode !== null) return Promise.resolve()
    return new Promise((resolve) => {
      this.process.once("exit", () => resolve())
      this.process.kill("SIGTERM")
    })
  }
}
