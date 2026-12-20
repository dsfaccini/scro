/**
 * The fake AWS of the proxy side (`proxy/e2e/fake-aws/README.md`, C78): a
 * Python HTTPS upstream for the AWS hosts that checks each SigV4 signature
 * with botocore's own signer and records every request in `requests.jsonl`.
 * Its uv environment also holds the clients the scenarios run: the AWS CLI
 * and boto3.
 */
import { type ChildProcess, spawn } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { run, waitFor } from "./processes"

/** What `fake-aws` writes to `ready.json` once it listens. */
const Ready = Schema.Struct({
  address: Schema.String,
  ca_pem: Schema.String,
  hosts: Schema.Array(Schema.String),
  test_upstream: Schema.String,
  requests: Schema.String,
  world: Schema.String,
})

/** One line of `requests.jsonl`: no header value and no body. */
export const AwsUpstreamRequest = Schema.Struct({
  host: Schema.String,
  method: Schema.String,
  path: Schema.String,
  operation: Schema.NullOr(Schema.String),
  verified: Schema.Boolean,
  reason: Schema.NullOr(Schema.String),
  /** The account whose key pair signed a verified request; `null` when unverified. */
  account: Schema.NullOr(Schema.String),
  status: Schema.Int,
})
export type AwsUpstreamRequest = typeof AwsUpstreamRequest.Type

/** The members of `world.json` the scenarios read. */
const World = Schema.Struct({
  region: Schema.String,
  account: Schema.String,
  access_key_id: Schema.String,
  secret_access_key: Schema.String,
  /** A second key pair, in an account that owns nothing: `GetCallerIdentity` names it, every other call is denied. */
  other_account: Schema.Struct({ account: Schema.String, access_key_id: Schema.String, secret_access_key: Schema.String }),
  minted: Schema.Struct({
    access_key_id: Schema.String,
    secret_access_key: Schema.String,
    session_token: Schema.String,
  }),
  inference_profile_arn: Schema.String,
  converse_text: Schema.String,
  instance_id: Schema.String,
  secrets: Schema.Record(Schema.String, Schema.Struct({ value: Schema.String })),
  parameters: Schema.Record(Schema.String, Schema.Struct({ value: Schema.String })),
})
export type AwsWorld = typeof World.Type

const decodeLine = Schema.decodeUnknownSync(Schema.fromJsonString(AwsUpstreamRequest))

export class FakeAws {
  private constructor(
    private readonly process: ChildProcess,
    /** The venv holding `fake-aws`, `aws` and `python`. */
    readonly bin: string,
    /** `SCRO_PROXY_TEST_UPSTREAM`'s entries for the AWS hosts. */
    readonly testUpstream: string,
    readonly caPem: string,
    private readonly requestsPath: string,
    readonly world: AwsWorld,
  ) {}

  /** Syncs the uv environment, then starts the fake in `dir` and waits for its `ready.json`. */
  static async start(input: { readonly proxyDir: string; readonly dir: string; readonly env: Readonly<Record<string, string>> }) {
    const project = join(input.proxyDir, "e2e", "fake-aws")
    await run("uv", ["sync", "--locked", "--directory", project], { env: input.env, timeoutMs: 300_000 })
    const bin = join(project, ".venv", "bin")
    const child = spawn(join(bin, "fake-aws"), ["--dir", input.dir], { stdio: ["ignore", "ignore", "inherit"] })
    const exited = new Promise<never>((_, reject) => child.once("exit", (code) => reject(new Error(`fake-aws exited with ${code}`))))
    const readyPath = join(input.dir, "ready.json")
    const ready = await Promise.race([
      exited,
      waitFor("the fake AWS", 30_000, () => (existsSync(readyPath) ? readFileSync(readyPath, "utf8") : undefined)),
    ])
    exited.catch(() => undefined)
    const r = Schema.decodeUnknownSync(Schema.fromJsonString(Ready))(ready)
    const world = Schema.decodeUnknownSync(Schema.fromJsonString(World))(readFileSync(r.world, "utf8"))
    return new FakeAws(child, bin, r.test_upstream, r.ca_pem, r.requests, world)
  }

  /** Every request the fake received, in order. */
  get requests(): ReadonlyArray<AwsUpstreamRequest> {
    if (!existsSync(this.requestsPath)) return []
    return readFileSync(this.requestsPath, "utf8")
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => decodeLine(line))
  }

  /** The requests from index `mark` on. */
  since(mark: number): ReadonlyArray<AwsUpstreamRequest> {
    return this.requests.slice(mark)
  }

  /** The requests from `mark` on that the fake named `operation`, such as `iam:ListRoles`. */
  calls(operation: string, mark: number): ReadonlyArray<AwsUpstreamRequest> {
    return this.since(mark).filter((r) => r.operation === operation)
  }

  close(): Promise<void> {
    if (this.process.exitCode !== null || this.process.signalCode !== null) return Promise.resolve()
    return new Promise((resolve) => {
      this.process.once("exit", () => resolve())
      this.process.kill("SIGTERM")
    })
  }
}
