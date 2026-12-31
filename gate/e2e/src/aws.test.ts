/**
 * The AWS gate end to end (`docs/design/aws-gate.md` §10, 5c; proxy
 * `docs/design/aws-proxy.md` §13): the real AWS CLI and boto3 → the proxy
 * process (test build), which signs with the vaulted key pair → the gate
 * process `/v1/authorize` → the fake AWS (`proxy/e2e/fake-aws`), which checks
 * each signature with botocore's own signer. Never a real credential.
 *
 * The person seals the fake AWS's key pair through the intake, as
 * `intake.test.ts` does; the clients run with the setup lines `scro import`
 * printed and the config file `scro setup aws` writes. One stack and one
 * fake for the file; the scenarios run in order.
 */
import { createHash, randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { AwsPolicy, awsDefaultPolicy } from "@scro/core/aws"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { captured } from "../../packages/core/src/aws/read/test-call"
import { approveOnce, beginApproval, denyApproval, signPolicy } from "./approver"
import type { FakeAws } from "./fake-aws"
import { scroBinary } from "./paths"
import { run, type RunResult } from "./processes"
import { agentId, Stack } from "./stack"
import { VaultActions } from "./vault-actions"

const credential = "aws-main"
const bucket = "scro-e2e-bucket"
const roleArn = "arn:aws:iam::123456789012:role/service-role/scro-e2e-bedrock-role"
const model = "amazon.nova-2-lite-v1:0"

/** One line of the proxy process log, the members the scenarios read. */
const LogLine = Schema.Struct({
  msg: Schema.String,
  host: Schema.optionalKey(Schema.String),
  path: Schema.optionalKey(Schema.String),
  status: Schema.optionalKey(Schema.Int),
  decision: Schema.optionalKey(Schema.String),
  credential: Schema.optionalKey(Schema.String),
  reason: Schema.optionalKey(Schema.String),
})
/** The proxy process's stored credentials, the member the scenarios read. */
const ProxyState = Schema.Struct({ credentials: Schema.Array(Schema.Struct({ id: Schema.String, ciphertext: Schema.String })) })
/** What the scenarios read of an AWS intent: each action and the documents it carries. */
const AwsIntent = Schema.Struct({
  actions: Schema.Array(Schema.Struct({ action: Schema.String })),
  facts: Schema.Array(Schema.Struct({ key: Schema.String, value: Schema.String })),
  documents: Schema.optionalKey(Schema.Array(Schema.Struct({ key: Schema.String, text: Schema.optionalKey(Schema.String), document: Schema.optionalKey(Schema.Unknown) }))),
})
const intentOf = (text: string) => Schema.decodeUnknownSync(Schema.fromJsonString(AwsIntent))(text)

const output = (result: RunResult) => `${result.stdout}${result.stderr}`
const approvalIdIn = (result: RunResult) => /\(approval (apr_[A-Za-z0-9_-]{16})\)/.exec(output(result))?.[1]

const median = (values: ReadonlyArray<number>) => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)] ?? Number.NaN
const p95 = (values: ReadonlyArray<number>) =>
  [...values].sort((a, b) => a - b)[Math.min(values.length - 1, Math.ceil(values.length * 0.95) - 1)] ?? Number.NaN

describe("the AWS CLI and boto3 through the proxy process and the AWS gate to the fake AWS", () => {
  let stack: Stack
  let fake: FakeAws
  let page: VaultActions
  let failed = false
  /** The setup lines' environment over the agent's: what every client runs with. */
  let clientEnv: Record<string, string> = {}
  /** Everything every client printed. */
  const printed: Array<string> = []
  /** The signatures of the presigned URLs scenario 6 fetched, which no log may hold. */
  const presignedSignatures = new Set<string>()
  /** The rules `aws-main` was sealed with, which a replace keeps. */
  let awsRules: Parameters<VaultActions["replace"]>[0]["rules"] = { allow: [], deny: [], inject: [] }

  beforeAll(async () => {
    stack = await Stack.start({ aws: true })
    if (stack.fakeAws === undefined) throw new Error("the stack started no fake AWS")
    fake = stack.fakeAws
    page = new VaultActions(stack)
    const { world } = fake
    const home = stack.agent.home

    // The person's main AWS key pair starts on the agent machine.
    mkdirSync(join(home, ".aws"), { mode: 0o700 })
    writeFileSync(
      join(home, ".aws", "credentials"),
      `[default]\naws_access_key_id = ${world.access_key_id}\naws_secret_access_key = ${world.secret_access_key}\nregion = ${world.region}\n`,
      { mode: 0o600 },
    )
    const intake = await page.openIntake()
    const importing = run(scroBinary, ["import", "--source", "aws", "--code", intake.code, "--yes"], {
      env: stack.agent.env,
      cwd: home,
      allowFailure: true,
      timeoutMs: 120_000,
    })
    const record = await page.waitForUpload(intake)
    const aws = await page.preset("aws")
    const regions = await page.prefilledRegions(intake, record, aws, "default")
    awsRules = page.fillPreset(aws, regions)
    await page.seal(intake, record, [
      {
        id: credential,
        rules: awsRules,
        gate: "aws",
        env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
        entries: [
          { name: "[default] aws_access_key_id", envName: "AWS_ACCESS_KEY_ID" },
          { name: "[default] aws_secret_access_key", envName: "AWS_SECRET_ACCESS_KEY" },
        ],
        keyPair: true,
      },
    ])
    const imported = await importing
    printed.push(output(imported))
    expect(imported.code, imported.stderr).toBe(0)

    // The setup lines `scro import` printed, as the shell runs them.
    const setup = new Map<string, string>()
    for (const line of imported.stdout.split("\n")) {
      const m = /^ {2}export ([A-Z_]+)=(.*)$/.exec(line)
      if (m?.[1] !== undefined && m[2] !== undefined) {
        setup.set(m[1], m[2].replace(/^"\$([A-Z_]+)"$/, (_, from: string) => stack.agent.env[from] ?? ""))
      }
    }
    expect([...setup.keys()]).toEqual([
      "AWS_CA_BUNDLE",
      "AWS_DEFAULT_REGION",
      "AWS_REGION",
      "AWS_REQUEST_CHECKSUM_CALCULATION",
      "AWS_STS_REGIONAL_ENDPOINTS",
      "AWS_ACCESS_KEY_ID",
      "AWS_SECRET_ACCESS_KEY",
    ])
    clientEnv = { ...stack.agent.env, ...Object.fromEntries(setup) }
    expect(clientEnv["AWS_ACCESS_KEY_ID"]).toBe("scro")

    const configured = await stack.agent.scro(["setup", "aws"])
    expect(configured.code, output(configured)).toBe(0)
    expect(readFileSync(join(home, ".aws", "config"), "utf8")).toContain("addressing_style = path")

    // The capability token reaches the new credential: the vault page's token edit.
    await page.act(
      { kind: "token.set_credentials", id: stack.agent.boot.token.slice("scro_".length, "scro_".length + 11), credentials: [...stack.agent.boot.credential_ids, credential] },
      Schema.Unknown,
    )
    // Policy version 1 of the AWS gate: its defaults, with the credential's account mapped, which
    // the policy page checks with GetCallerIdentity through the fetch (aws-gate.md §8).
    const mark = fake.requests.length
    await signPolicy(
      stack.browser,
      stack.phone,
      null,
      { ...awsDefaultPolicy, credentials: [{ credential, account: world.account }] },
      { gate: "aws", regions: { [credential]: world.region } },
    )
    expect(fake.calls("sts:GetCallerIdentity", mark).map((r) => r.verified)).toEqual([true])
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
  })

  /** `aws`, the AWS CLI, with the client environment and `env` over it; `undefined` unsets a variable. */
  const aws = async (args: ReadonlyArray<string>, env: Readonly<Record<string, string | undefined>> = {}) => {
    const result = await run(join(fake.bin, "aws"), args, {
      env: Object.fromEntries(Object.entries({ ...clientEnv, ...env }).filter((e): e is [string, string] => e[1] !== undefined)),
      allowFailure: true,
      timeoutMs: 120_000,
    })
    printed.push(output(result))
    if (process.env["E2E_VERBOSE"] === "1") console.log(`$ aws ${args.join(" ")}\nexit ${result.code}\n${output(result)}`)
    return result
  }

  /** A boto3 script, run by the clients' Python in isolated mode with the client environment. */
  const boto3 = async (script: string) => {
    const result = await run(join(fake.bin, "python"), ["-I", "-c", script], { env: clientEnv, allowFailure: true, timeoutMs: 180_000 })
    printed.push(output(result))
    return result
  }

  /** The credential stamp of `aws-main` as the proxy process stores it: the first 16 bytes of SHA-256 over its sealed secret, in hex (C80). */
  const credentialStamp = () => {
    const state = Schema.decodeUnknownSync(Schema.fromJsonString(ProxyState))(readFileSync(join(stack.dir, "proxy-data", "state.json"), "utf8"))
    const sealed = state.credentials.find((c) => c.id === credential)?.ciphertext
    if (sealed === undefined) throw new Error(`the proxy process stores no ${credential}`)
    return createHash("sha256").update(Buffer.from(sealed, "base64")).digest().subarray(0, 16).toString("hex")
  }

  /** The proxy process log's request lines from line `from` on. */
  const proxyRequests = (from = 0) =>
    readFileSync(join(stack.dir, "proxy.log"), "utf8")
      .split("\n")
      .filter((line) => line.startsWith("{") && line.endsWith("}"))
      .slice(from)
      .map((line) => Schema.decodeUnknownSync(Schema.fromJsonString(LogLine))(line))
      .filter((l) => l.msg === "request")
  const proxyMark = () =>
    readFileSync(join(stack.dir, "proxy.log"), "utf8")
      .split("\n")
      .filter((line) => line.startsWith("{") && line.endsWith("}")).length

  /** Exactly one request reached upstream for `operation` since `mark`, and the fake verified the proxy's signature. */
  const reachedOnce = (operation: string, mark: number) => expect(fake.calls(operation, mark).map((r) => [r.verified, r.status < 400])).toEqual([[true, true]])
  const neverReached = (operation: string, mark: number) => expect(fake.calls(operation, mark)).toEqual([])

  it("1. list and describe reads are allowed: one authorize call each, upstream reached once", async () => {
    const reads: ReadonlyArray<readonly [ReadonlyArray<string>, string, string, string]> = [
      [["iam", "list-roles"], "iam:ListRoles", "iam.amazonaws.com:443", "scro-e2e-bedrock-role"],
      [["bedrock", "list-foundation-models"], "bedrock:ListFoundationModels", "bedrock.us-east-1.amazonaws.com:443", model],
      [["s3", "ls"], "s3:ListBuckets", "s3.amazonaws.com:443", "scro-e2e-bare"],
    ]
    for (const [args, operation, host, shown] of reads) {
      const mark = fake.requests.length
      const logMark = proxyMark()
      const result = await aws(args)
      expect(result.code, output(result)).toBe(0)
      expect(result.stdout).toContain(shown)
      reachedOnce(operation, mark)
      expect(proxyRequests(logMark).map((l) => [l.host, l.decision, l.credential])).toEqual([[host, "allow", credential]])
    }
  })

  it("2. minting is locked: AccessDenied after one attempt under legacy and standard retries, upstream never reached", async () => {
    const mints: ReadonlyArray<readonly [ReadonlyArray<string>, string, string]> = [
      [["sts", "assume-role", "--role-arn", roleArn, "--role-session-name", "e2e"], "sts:AssumeRole", "sts.us-east-1.amazonaws.com:443"],
      [["iam", "create-access-key", "--user-name", "scro-e2e"], "iam:CreateAccessKey", "iam.amazonaws.com:443"],
    ]
    for (const mode of ["legacy", "standard"]) {
      for (const [args, operation, host] of mints) {
        const mark = fake.requests.length
        const logMark = proxyMark()
        const result = await aws(args, { AWS_RETRY_MODE: mode })
        expect(result.code).not.toBe(0)
        expect(output(result)).toContain("(AccessDenied)")
        expect(output(result)).toContain("the action is locked and no policy can allow it")
        neverReached(operation, mark)
        expect(proxyRequests(logMark).map((l) => [l.host, l.decision, l.status])).toEqual([[host, "deny", 403]])
      }
    }
  })

  it("3. a passed role asks; a run before the approval joins it and moves its record, which the vault page checks; the next run goes out once, a third asks again", async () => {
    const job = ["bedrock", "create-model-customization-job", "--job-name", "scro-e2e-job", "--custom-model-name", "scro-e2e-model",
      "--role-arn", roleArn, "--base-model-identifier", model, "--training-data-config", `s3Uri=s3://${bucket}/train.jsonl`,
      "--output-data-config", `s3Uri=s3://${bucket}/out/`, "--hyper-parameters", "epochCount=1"]  // prettier-ignore
    const operation = "bedrock:CreateModelCustomizationJob"
    const mark = fake.requests.length
    const logMark = proxyMark()
    const asked = await aws(job)
    expect(asked.code).not.toBe(0)
    expect(output(asked)).toContain("(ScroApprovalPending)")
    expect(output(asked)).toContain("bedrock.job_create")
    expect(output(asked)).toContain("iam.pass_role")
    const id = approvalIdIn(asked)
    if (id === undefined) throw new Error(`no approval in ${output(asked)}`)
    expect(proxyRequests(logMark).filter((l) => l.host === "bedrock.us-east-1.amazonaws.com:443")).toHaveLength(1)
    const first = await beginApproval(stack.browser, id)

    // The CLI draws a fresh clientRequestToken each run; the retry digest leaves it out, so this run joins.
    const joined = await aws(job)
    expect(approvalIdIn(joined)).toBe(id)
    const moved = await beginApproval(stack.browser, id)
    expect(moved.requestId).not.toBe(first.requestId)
    neverReached(operation, mark)

    // The vault page checks the intent against the record of the run that joined (aws-proxy.md §13).
    const approved = await approveOnce(stack.browser, stack.phone, id)
    expect(approved.requestId).toBe(moved.requestId)
    expect(intentOf(approved.intent).actions.map((a) => a.action)).toEqual(expect.arrayContaining(["bedrock.job_create", "iam.pass_role"]))

    const allowed = await aws(job)
    expect(allowed.code, output(allowed)).toBe(0)
    expect(allowed.stdout).toContain("jobArn")
    reachedOnce(operation, mark)

    const again = await aws(job)
    expect(output(again)).toContain("(ScroApprovalPending)")
    const next = approvalIdIn(again)
    expect(next).toBeDefined()
    expect(next).not.toBe(id)
    reachedOnce(operation, mark)
    if (next !== undefined) await denyApproval(stack.browser, next)
  })

  it("4. a secret value and a parameter value ask, naming the secret; the value reaches the client only after the approval, never the gate's log or database", async () => {
    const { world } = fake
    const reads: ReadonlyArray<readonly [ReadonlyArray<string>, string, string, string]> = [
      [["secretsmanager", "get-secret-value", "--secret-id", "scro-e2e-secret"], "secretsmanager:GetSecretValue", "scro-e2e-secret",
        world.secrets["scro-e2e-secret"]?.value ?? ""],
      [["ssm", "get-parameter", "--name", "/scro-e2e/db-password", "--with-decryption"], "ssm:GetParameter", "/scro-e2e/db-password",
        world.parameters["/scro-e2e/db-password"]?.value ?? ""],
    ]  // prettier-ignore
    for (const [args, operation, name, value] of reads) {
      expect(value).not.toBe("")
      const mark = fake.requests.length
      const asked = await aws(args)
      expect(output(asked)).toContain("(ScroApprovalPending)")
      expect(output(asked)).toContain(name)
      expect(output(asked)).not.toContain(value)
      neverReached(operation, mark)
      const id = approvalIdIn(asked)
      if (id === undefined) throw new Error(`no approval in ${output(asked)}`)
      await approveOnce(stack.browser, stack.phone, id)
      const read = await aws(args)
      expect(read.code, output(read)).toBe(0)
      expect(read.stdout).toContain(value)
      reachedOnce(operation, mark)
      const gate = ["gate.log", "scro.db", "scro.db-wal"].filter((f) => existsSync(join(stack.dir, f)))
      expect(gate.filter((f) => readFileSync(join(stack.dir, f), "latin1").includes(value))).toEqual([])
    }
  })

  it("5. a bucket policy write asks with the current policy looked up through the fetch; a failed lookup denies", async () => {
    const policy = JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Sid: "E2eRead", Effect: "Allow", Principal: { AWS: "arn:aws:iam::123456789012:root" }, Action: "s3:GetObject", Resource: `arn:aws:s3:::${bucket}/*` }],
    })
    const mark = fake.requests.length
    const asked = await aws(["s3api", "put-bucket-policy", "--bucket", bucket, "--policy", policy])
    expect(output(asked)).toContain("(ScroApprovalPending)")
    expect(output(asked)).toContain("bucket.policy_write")
    const id = approvalIdIn(asked)
    if (id === undefined) throw new Error(`no approval in ${output(asked)}`)
    // The gate read the policy in force through the proxy process's fetch, signed with the vaulted pair.
    expect(fake.calls("s3:GetBucketPolicy", mark).map((r) => [r.path, r.verified, r.status])).toEqual([[`/${bucket}`, true, 200]])
    neverReached("s3:PutBucketPolicy", mark)
    const { intent } = await beginApproval(stack.browser, id)
    expect(intent).toContain("OwnerOnly")
    expect(intent).toContain("E2eRead")
    await denyApproval(stack.browser, id)

    const missing = "scro-e2e-missing"
    const failedMark = fake.requests.length
    const denied = await aws(["s3api", "put-bucket-policy", "--bucket", missing, "--policy", policy])
    expect(denied.code).not.toBe(0)
    expect(output(denied)).toContain("(AccessDenied)")
    expect(output(denied)).not.toContain("ScroApprovalPending")
    expect(fake.calls("s3:GetBucketPolicy", failedMark).map((r) => [r.path, r.status])).toEqual([[`/${missing}`, 404]])
    neverReached("s3:PutBucketPolicy", failedMark)
  })

  it("6. an operation the pinned models do not name, and a presigned URL, are denied; upstream never reached", async () => {
    // A fake IAM operation in the client's own models (~/.aws/models), which botocore reads before its own.
    const models = join(stack.agent.home, ".aws", "models")
    const added = await boto3(`
import json, os, botocore.loaders
loader = botocore.loaders.Loader()
model = loader.load_service_model("iam", "service-2")
model["operations"]["ScroE2eUnnamed"] = dict(model["operations"]["GetAccountSummary"], name="ScroE2eUnnamed")
path = os.path.join(${JSON.stringify(models)}, "iam", model["metadata"]["apiVersion"])
os.makedirs(path)
open(os.path.join(path, "service-2.json"), "w").write(json.dumps(model))
`)
    expect(added.code, output(added)).toBe(0)
    try {
      const mark = fake.requests.length
      const unnamed = await aws(["iam", "scro-e2e-unnamed"])
      expect(unnamed.code).not.toBe(0)
      expect(output(unnamed)).toContain("(AccessDenied)")
      expect(output(unnamed)).toContain("ScroE2eUnnamed")
      expect(fake.since(mark)).toEqual([])
    } finally {
      rmSync(models, { recursive: true, force: true })
    }

    // The AWS CLI presigns with SigV2; boto3, told to, with SigV4.
    const cli = await aws(["s3", "presign", `s3://${bucket}/hello.txt`])
    expect(cli.code, output(cli)).toBe(0)
    const sdk = await boto3(`
import boto3, botocore.config
s3 = boto3.client("s3", config=botocore.config.Config(signature_version="s3v4"))
print(s3.generate_presigned_url("get_object", Params={"Bucket": ${JSON.stringify(bucket)}, "Key": "hello.txt"}))
`)
    expect(sdk.code, output(sdk)).toBe(0)
    const urls = [cli.stdout.trim(), sdk.stdout.trim()]
    expect(urls.map((u) => [/[?&]Signature=/.test(u), /[?&]X-Amz-Signature=/.test(u)])).toEqual([
      [true, false],
      [false, true],
    ])
    // The proxy process refuses query authentication, SigV2 and SigV4, before the gate (aws-proxy.md §4, C81).
    const ca = clientEnv["SSL_CERT_FILE"] ?? ""
    for (const url of urls) {
      const query = new URL(url).searchParams
      for (const name of ["Signature", "X-Amz-Signature"]) {
        const value = query.get(name)
        if (value !== null) presignedSignatures.add(value)
      }
      const mark = fake.requests.length
      const fetched = await run("curl", ["-sS", "--proxy", clientEnv["HTTPS_PROXY"] ?? "", "--proxy-cacert", ca, "--cacert", ca, "-w", "\n%{http_code}", url], {
        env: { PATH: "/usr/bin:/bin" },
        allowFailure: true,
      })
      printed.push(output(fetched))
      expect(fetched.stdout.trim().split("\n").at(-1)).toBe("403")
      expect(fetched.stdout).toContain("the URL carries query authentication")
      expect(fake.since(mark)).toEqual([])
    }
  })

  it("7. a copy carries x-amz-copy-source and reads its source as object.read beside object.put; a delete still asks under a grant for puts", async () => {
    const owner = ["--expected-bucket-owner", fake.world.account]
    const file = join(stack.agent.home, "put.txt")
    writeFileSync(file, `written by the e2e ${randomBytes(4).toString("hex")}\n`)
    const metadata = JSON.stringify({ ["__proto__"]: "fixture marker", format: "text" })
    const put = (key: string) => aws(["s3api", "put-object", "--bucket", bucket, "--key", key, "--body", file, "--metadata", metadata, ...owner])

    // A put asks; approved with a grant for puts under e2e/, the next put to another key there goes out unasked.
    const mark = fake.requests.length
    const asked = await put("e2e/one.txt")
    const putId = approvalIdIn(asked)
    if (putId === undefined) throw new Error(`no approval in ${output(asked)}`)
    const review = await beginApproval(stack.browser, putId)
    const facts = intentOf(review.intent).facts
    expect(facts.find((fact) => fact.key === "member:Metadata")?.value).toBe('{"__proto__":"fixture marker","format":"text"}')
    expect(facts.find((fact) => fact.key === "request:unshown")?.value).toBe("the body")
    expect(review.context).toContainEqual({ label: "Not shown here", text: "Approving sends the body unseen.", tone: "warning" })
    await approveOnce(stack.browser, stack.phone, putId, { width: "keyPrefix", limit: { minutes: 30, uses: 5 } })
    expect((await put("e2e/one.txt")).code).toBe(0)
    expect((await put("e2e/two.txt")).code).toBe(0)
    expect(fake.calls("s3:PutObject", mark).map((r) => [r.path, r.verified])).toEqual([
      [`/${bucket}/e2e/one.txt`, true],
      [`/${bucket}/e2e/two.txt`, true],
    ])

    const copy = ["s3api", "copy-object", "--bucket", bucket, "--key", "e2e/copy.txt", "--copy-source", `${bucket}/hello.txt`, ...owner]
    const copyAsked = await aws(copy)
    expect(output(copyAsked)).toContain("(ScroApprovalPending)")
    const copyId = approvalIdIn(copyAsked)
    if (copyId === undefined) throw new Error(`no approval in ${output(copyAsked)}`)
    const approved = await approveOnce(stack.browser, stack.phone, copyId)
    expect(intentOf(approved.intent).actions.map((a) => a.action).sort()).toEqual(["object.put", "object.read"])
    const copied = await aws(copy)
    expect(copied.code, output(copied)).toBe(0)
    // The fake verified a signature over x-amz-copy-source, so the proxy process carried it through.
    reachedOnce("s3:CopyObject", mark)

    const deleted = await aws(["s3api", "delete-object", "--bucket", bucket, "--key", "e2e/one.txt", ...owner])
    expect(output(deleted)).toContain("(ScroApprovalPending)")
    expect(output(deleted)).toContain("object.delete")
    neverReached("s3:DeleteObject", mark)
    const deleteId = approvalIdIn(deleted)
    if (deleteId !== undefined) await denyApproval(stack.browser, deleteId)
  })

  it("7b. aws s3 cp of a file it sends in parts names no bucket owner: one approved grant covers every part, once scro confirmed the owner on S3", async () => {
    const file = join(stack.agent.home, "large.bin")
    writeFileSync(file, randomBytes(9 * 1024 * 1024))
    const upload = () => aws(["s3", "cp", file, `s3://${bucket}/large/large.bin`, "--no-progress"])
    const mark = fake.requests.length
    const asked = await upload()
    const id = approvalIdIn(asked)
    if (id === undefined) throw new Error(`no approval in ${output(asked)}`)
    neverReached("s3:CreateMultipartUpload", mark)
    const approved = await approveOnce(stack.browser, stack.phone, id, { width: "exact", limit: { minutes: 15, uses: 10 } })
    expect(intentOf(approved.intent).documents?.find((d) => d.key === "lookup:0:bucket-owner")?.document).toBe(fake.world.account)

    const sent = await upload()
    expect(sent.code, output(sent)).toBe(0)
    reachedOnce("s3:CreateMultipartUpload", mark)
    expect(fake.calls("s3:UploadPart", mark).map((r) => [r.verified, r.status])).toEqual([
      [true, 200],
      [true, 200],
    ])
    reachedOnce("s3:CompleteMultipartUpload", mark)

    const elsewhere = await aws(["s3", "cp", file, `s3://${bucket}/large/other.bin`, "--no-progress"])
    const otherId = approvalIdIn(elsewhere)
    if (otherId === undefined) throw new Error(`no approval in ${output(elsewhere)}`)
    await denyApproval(stack.browser, otherId)
  })

  it("8. Converse with a document's s3Location asks as object.read; without one, and by inference profile ARN, it is allowed; the gate round trip per call is measured", async () => {
    const { world } = fake
    const text = (content: unknown) => JSON.stringify([{ role: "user", content }])
    const mark = fake.requests.length
    const located = await aws(["bedrock-runtime", "converse", "--model-id", model, "--messages",
      text([{ document: { format: "txt", name: "hello", source: { s3Location: { uri: `s3://${bucket}/hello.txt` } } } }, { text: "Summarize" }])])  // prettier-ignore
    expect(output(located)).toContain("(ScroApprovalPending)")
    expect(output(located)).toContain("object.read")
    neverReached("bedrock-runtime:Converse", mark)
    const id = approvalIdIn(located)
    if (id !== undefined) await denyApproval(stack.browser, id)

    for (const modelId of [model, world.inference_profile_arn]) {
      const callMark = fake.requests.length
      const result = await aws(["bedrock-runtime", "converse", "--model-id", modelId, "--messages", text([{ text: "Hi" }])])
      expect(result.code, output(result)).toBe(0)
      expect(result.stdout).toContain(world.converse_text)
      reachedOnce("bedrock-runtime:Converse", callMark)
    }

    // The gate round trip: the proxy process's authorize call for one Converse, from the
    // proxy process's side of loopback, timed at the gate's /v1/authorize.
    const secret = /^export SCRO_GATE_SEAM_SECRET=(\S+)$/m.exec(readFileSync(join(stack.dir, "topology.sh"), "utf8"))?.[1]
    if (secret === undefined) throw new Error("topology.sh names no seam secret")
    const call = captured("bedrock-runtime Converse")
    const bytes = Buffer.from(call.body_b64, "base64url")
    const stamp = credentialStamp()
    const times: Array<number> = []
    for (let i = 0; i < 30; i++) {
      const started = performance.now()
      const response = await fetch(`${stack.browser.baseUrl}/v1/authorize`, {
        method: "POST",
        headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
        body: JSON.stringify({
          ...call,
          request_id: `req_${randomBytes(16).toString("base64url").slice(0, 22)}`,
          gate: "aws",
          agent_id: agentId,
          agent_addr: "127.0.0.1",
          credential_ids: [credential],
          credential_stamps: { [credential]: stamp },
          body_sha256: createHash("sha256").update(bytes).digest("hex"),
        }),
      })
      const answer = await response.text()
      times.push(performance.now() - started)
      expect(answer).toContain('"decision":"allow"')
    }
    // Through the whole chain, for scale: one boto3 client, ten Converse calls.
    const chain = await boto3(`
import boto3, json, time
client = boto3.client("bedrock-runtime")
times = []
for _ in range(10):
    started = time.perf_counter()
    client.converse(modelId=${JSON.stringify(model)}, messages=[{"role": "user", "content": [{"text": "Hi"}]}])
    times.append((time.perf_counter() - started) * 1000)
print(json.dumps(times))
`)
    expect(chain.code, output(chain)).toBe(0)
    const chainTimes = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Array(Schema.Number)))(chain.stdout.trim())
    const ms = (n: number) => n.toFixed(1)
    console.log(
      `gate round trip per Converse authorize call: median ${ms(median(times.slice(5)))} ms, p95 ${ms(p95(times.slice(5)))} ms over ${times.length - 5} calls; ` +
        `boto3 Converse through the whole chain: median ${ms(median(chainTimes.slice(1)))} ms over ${chainTimes.length - 1} calls`,
    )
  })

  it("9. ssm send-command is denied by default, allowed under a signed rule naming its document and instance, and denied for another instance", async () => {
    const { world } = fake
    const send = (instance: string) =>
      aws(["ssm", "send-command", "--document-name", "AWS-RunPatchBaseline", "--instance-ids", instance, "--parameters", "Operation=Scan"])
    const mark = fake.requests.length
    const denied = await send(world.instance_id)
    expect(denied.code).not.toBe(0)
    expect(output(denied)).toContain("(AccessDeniedException)")
    expect(output(denied)).toContain("ssm.run")
    neverReached("ssm:SendCommand", mark)

    await signPolicy(
      stack.browser,
      stack.phone,
      1,
      {
        ...awsDefaultPolicy,
        rules: [...awsDefaultPolicy.rules, { action: "ssm.run", when: { document: "AWS-RunPatchBaseline", instance: world.instance_id }, mode: "allow" }],
        credentials: [{ credential, account: world.account }],
      },
      { gate: "aws" },
    )
    const allowed = await send(world.instance_id)
    expect(allowed.code, output(allowed)).toBe(0)
    expect(allowed.stdout).toContain(world.instance_id)
    reachedOnce("ssm:SendCommand", mark)

    const other = await send("i-0c0ffee0e2e000002")
    expect(other.code).not.toBe(0)
    expect(output(other)).toContain("(AccessDeniedException)")
    reachedOnce("ssm:SendCommand", mark)
  })

  it("10. the bidirectional stream route gets the proxy process's 403 before upstream", async () => {
    const mark = fake.requests.length
    const ca = clientEnv["SSL_CERT_FILE"] ?? ""
    const result = await run("curl", ["-sS", "-X", "POST", "--proxy", clientEnv["HTTPS_PROXY"] ?? "", "--proxy-cacert", ca, "--cacert", ca,
      "-H", "content-type: application/json", "--data", "{}", "-w", "\n%{http_code}",
      `https://bedrock-runtime.${fake.world.region}.amazonaws.com/model/amazon.nova-sonic-v1%3A0/invoke-with-bidirectional-stream`],  // prettier-ignore
      { env: { PATH: "/usr/bin:/bin" }, allowFailure: true },
    )
    printed.push(output(result))
    expect(result.stdout.trim().split("\n").at(-1)).toBe("403")
    expect(result.stdout).toContain("a deny rule matches")
    expect(fake.since(mark)).toEqual([])
  })

  it("11. a locked vault gets 503; after the unlock the same call goes out", async () => {
    const call = `
import boto3, botocore.config, botocore.exceptions
client = boto3.client("sts", config=botocore.config.Config(retries={"total_max_attempts": 1}))
try:
    print(client.get_caller_identity()["Account"])
except botocore.exceptions.ClientError as e:
    print(e.response["ResponseMetadata"]["HTTPStatusCode"], e.response["Error"]["Code"], e.response["Error"]["Message"])
`
    const mark = fake.requests.length
    await page.lockVault()
    try {
      const locked = await boto3(call)
      expect(locked.stdout).toContain("503 ServiceUnavailable scro: vault locked")
      neverReached("sts:GetCallerIdentity", mark)
    } finally {
      await page.unlockVault()
    }
    const open = await boto3(call)
    expect(open.stdout.trim()).toBe(fake.world.account)
    reachedOnce("sts:GetCallerIdentity", mark)
  })

  it("12. aws-chunked with the checksum setup line unset is refused with its reason; upstream never reached", async () => {
    const file = join(stack.agent.home, "chunked.txt")
    writeFileSync(file, "framed as aws-chunked\n")
    const mark = fake.requests.length
    const result = await aws(["s3api", "put-object", "--bucket", bucket, "--key", "e2e/chunked.txt", "--body", file], {
      AWS_REQUEST_CHECKSUM_CALCULATION: undefined,
    })
    expect(result.code).not.toBe(0)
    expect(output(result)).toContain("the body is framed as aws-chunked")
    expect(output(result)).toContain("set AWS_REQUEST_CHECKSUM_CALCULATION=when_required")
    neverReached("s3:PutObject", mark)
  })

  /** Replaces `aws-main`'s stored key pair with `id` and `secret`, sealed again: its credential stamp changes. */
  const replaceKeyPair = async (id: string, secret: string) => {
    const pair = new TextEncoder().encode(`${id}:${secret}`)
    try {
      await page.replace({ id: credential, rules: awsRules, gate: "aws", env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"] }, pair)
    } finally {
      pair.fill(0)
    }
  }
  const secretRead = ["secretsmanager", "get-secret-value", "--secret-id", "scro-e2e-secret"]
  /** The accounts of the gate's account checks since `mark`: each GetCallerIdentity the fake verified. */
  const accountChecks = (mark: number) => fake.calls("sts:GetCallerIdentity", mark).map((r) => [r.verified, r.account])

  it("13. the same key pair sealed again changes its credential stamp: the next call checks the account once and stays allowed (C85)", async () => {
    const { world } = fake
    // An account-scoped allow: it matches only while the credential map's account is confirmed.
    await signPolicy(
      stack.browser,
      stack.phone,
      2,
      {
        ...awsDefaultPolicy,
        rules: [
          ...awsDefaultPolicy.rules,
          { action: "ssm.run", when: { document: "AWS-RunPatchBaseline", instance: world.instance_id }, mode: "allow" },
          { action: "secret.read", account: world.account, when: { secret: "scro-e2e-secret" }, mode: "allow" },
        ],
        credentials: [{ credential, account: world.account }],
      },
      { gate: "aws" },
    )
    const before = fake.requests.length
    const allowed = await aws(secretRead)
    expect(allowed.code, output(allowed)).toBe(0)
    reachedOnce("secretsmanager:GetSecretValue", before)
    expect(accountChecks(before)).toEqual([])

    await replaceKeyPair(world.access_key_id, world.secret_access_key)
    const mark = fake.requests.length
    const again = await aws(secretRead)
    expect(again.code, output(again)).toBe(0)
    reachedOnce("secretsmanager:GetSecretValue", mark)
    expect(accountChecks(mark)).toEqual([[true, world.account]])
    const third = await aws(secretRead)
    expect(third.code, output(third)).toBe(0)
    expect(accountChecks(mark)).toEqual([[true, world.account]])
  })

  it("14. a verified account mismatch denies an account-scoped allow and a default read, with one account check", async () => {
    const { world } = fake
    const other = world.other_account
    await replaceKeyPair(other.access_key_id, other.secret_access_key)
    try {
      const mark = fake.requests.length
      const message = `the key pair of ${credential} is in account ${other.account}. The policy maps it to account ${world.account}.`
      const denied = await aws(secretRead)
      expect(denied.code).not.toBe(0)
      expect(output(denied)).toContain("(AccessDeniedException)")
      expect(output(denied)).toContain(message)
      expect(approvalIdIn(denied)).toBeUndefined()
      const identity = await aws(["sts", "get-caller-identity"])
      expect(identity.code).not.toBe(0)
      expect(output(identity)).toContain(message)
      neverReached("secretsmanager:GetSecretValue", mark)
      expect(accountChecks(mark)).toEqual([[true, other.account]])
    } finally {
      await replaceKeyPair(world.access_key_id, world.secret_access_key)
    }
    // The person's own key pair, sealed again, is checked and mapped again.
    const mark = fake.requests.length
    const back = await aws(secretRead)
    expect(back.code, output(back)).toBe(0)
    expect(accountChecks(mark)).toEqual([[true, world.account]])
  })

  it("15. access key placeholders select among credentials for the same and different accounts", async () => {
    const { world } = fake
    const preset = await page.preset("aws")
    const add = async (label: string, keyId: string, keySecret: string) => {
      const pair = new TextEncoder().encode(`${keyId}:${keySecret}`)
      try {
        return await page.add(preset, awsRules, pair, [agentId], [`AWS_${label}_ACCESS_KEY_ID`, `AWS_${label}_SECRET_ACCESS_KEY`])
      } finally {
        pair.fill(0)
      }
    }
    const same = await add("SAME", world.access_key_id, world.secret_access_key)
    const other = await add("OTHER", world.other_account.access_key_id, world.other_account.secret_access_key)
    const choices = [
      { id: credential, account: world.account, placeholder: clientEnv["AWS_ACCESS_KEY_ID"] },
      { ...same, account: world.account },
      { ...other, account: world.other_account.account },
    ]
    const { policy, version } = await stack.browser.get("/api/policy?gate=aws", Schema.Struct({ policy: AwsPolicy, version: Schema.NullOr(Schema.Int) }))
    await signPolicy(
      stack.browser,
      stack.phone,
      version,
      {
        ...policy,
        credentials: [
          ...(policy.credentials ?? []),
          { credential: same.id, account: world.account },
          { credential: other.id, account: world.other_account.account },
        ],
      },
      { gate: "aws", regions: { [same.id]: world.region, [other.id]: world.region } },
    )

    for (const { id, account, placeholder } of choices) {
      const mark = fake.requests.length
      const logMark = proxyMark()
      const result = await aws(["sts", "get-caller-identity"], { AWS_ACCESS_KEY_ID: placeholder, AWS_SECRET_ACCESS_KEY: placeholder })
      expect(result.code, output(result)).toBe(0)
      expect(output(result)).toContain(account)
      expect(accountChecks(mark)).toEqual([[true, account]])
      expect(proxyRequests(logMark).map((request) => request.credential)).toEqual([id])
    }
  })

  it("16. keys, signatures and header values stay out of logs, and keys stay out of client output", () => {
    const { world } = fake
    const logs = ["proxy.log", "gate.log"].map((f) => readFileSync(join(stack.dir, f), "utf8"))
    const keys = [world.access_key_id, world.secret_access_key, world.other_account.access_key_id, world.other_account.secret_access_key,
      world.minted.access_key_id, world.minted.secret_access_key, world.minted.session_token]  // prettier-ignore
    // Counts only, so a failure prints no value.
    expect(keys.filter((k) => logs.some((log) => log.includes(k)) || printed.some((text) => text.includes(k))).length).toBe(0)
    // Signatures and header values: the SigV4 Authorization's parts, the presigned URLs' signatures,
    // the clients' User-Agent values.
    expect(presignedSignatures.size).toBe(2)
    const headerParts = ["AWS4-HMAC-SHA256", "Signature=", "Credential=", ...presignedSignatures, "aws-cli/", "Boto3/", "Botocore/"]
    expect(headerParts.filter((part) => logs.some((log) => log.includes(part))).length).toBe(0)
    // A signature the proxy process wrote; the presigned URL's own X-Amz-Signature is the client's, over the placeholder.
    expect(printed.filter((text) => /(?<!X-Amz-)Signature=[0-9a-f]{64}/.test(text)).length).toBe(0)
  })
})
