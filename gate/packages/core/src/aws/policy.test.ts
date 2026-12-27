/**
 * The AWS policy (`gate/docs/design/aws-gate.md` §6; 5b step 6) on captured
 * botocore requests: the generic evaluator over the AWS rule scope, the S3
 * owner rule, the credential map and the default policy.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import type { Mode } from "../mode"
import { awsActionNames, awsActions } from "./actions"
import { type AwsClassification, classifyAwsCall } from "./classify"
import type { ReadableCall } from "./read"
import { bodyText, captured, call as testCall, withBody } from "./read/test-call"
import {
  type AwsCallAction,
  awsCallActions,
  awsCredentialChoice,
  awsDefaultPolicy,
  AwsPolicy,
  type AwsRule,
  callAccount,
  evaluateAws,
  ruleFacts,
} from "./policy"

const account = "123456789012"
const other = "210987654321"

const classified = (c: ReadableCall, credentialAccount: string | undefined): AwsClassification =>
  Result.match(classifyAwsCall(c, credentialAccount === undefined ? {} : { credentialAccount }), {
    onFailure: (u) => {
      throw new Error(`Unclassified ${u.code}: ${u.message}`)
    },
    onSuccess: (r) => r,
  })

/** The capture's actions with their call, under a credential the map gives `credentialAccount`. */
const callActions = (c: ReadableCall, credentialAccount: string = account): ReadonlyArray<AwsCallAction> =>
  awsCallActions(classified(c, credentialAccount), credentialAccount)

/** The capture's actions under a credential the map gives no account. */
const unmappedActions = (c: ReadableCall): ReadonlyArray<AwsCallAction> => awsCallActions(classified(c, undefined), undefined)

const withRules = (...rules: ReadonlyArray<AwsRule>): AwsPolicy => ({ ...awsDefaultPolicy, rules: [...awsDefaultPolicy.rules, ...rules] })

const modes = (policy: AwsPolicy, actions: ReadonlyArray<AwsCallAction>): ReadonlyArray<Mode> =>
  evaluateAws(policy, { agentId: "laptop", actions }).actions.map((d) => d.mode)

const mode = (policy: AwsPolicy, actions: ReadonlyArray<AwsCallAction>): Mode => evaluateAws(policy, { agentId: "laptop", actions }).mode

const sendCommand = (change: (body: Record<string, unknown>) => Record<string, unknown>): ReadableCall => {
  const c = captured("ssm SendCommand")
  const body: Record<string, unknown> = JSON.parse(bodyText(c))
  return withBody(c, JSON.stringify(change(body)))
}

const withOwner = (c: ReadableCall, owner: string): ReadableCall => ({ ...c, headers: { ...c.headers, "x-amz-expected-bucket-owner": owner } })

describe("the AWS default policy", () => {
  it("gives each unlocked action its default mode and no rule to a locked one", () => {
    for (const name of awsActionNames) {
      const rules = awsDefaultPolicy.rules.filter((r) => r.action === name)
      assert.deepStrictEqual(
        rules.map((r) => r.mode),
        awsActions[name].locked ? [] : [awsActions[name].defaultMode],
        name,
      )
    }
    assert.isTrue(Schema.is(AwsPolicy)(awsDefaultPolicy))
  })

  it("allows list reads, asks for data reads and denies running code, on captured requests", () => {
    assert.strictEqual(mode(awsDefaultPolicy, callActions(captured("s3 ListBuckets"))), "allow")
    assert.strictEqual(mode(awsDefaultPolicy, callActions(captured("secretsmanager GetSecretValue"))), "ask")
    assert.strictEqual(mode(awsDefaultPolicy, callActions(captured("ssm SendCommand"))), "deny")
    assert.strictEqual(mode(awsDefaultPolicy, callActions(captured("ssm StartSession"))), "deny")
  })

  it("keeps a locked action deny under a rule that allows everything", () => {
    assert.strictEqual(mode(withRules({ action: "*", mode: "allow" }), callActions(captured("sts AssumeRole"))), "deny")
    assert.isFalse(Schema.is(AwsPolicy)(withRules({ action: "sts.credential_mint", mode: "allow" })))
  })
})

describe("a rule allowing ssm.run by document and instance", () => {
  const policy = withRules({ action: "ssm.run", when: { document: "AWS-RunShellScript", instance: "i-0abc" }, mode: "allow" })

  it("allows that document on that instance", () => {
    const [run] = modes(policy, callActions(captured("ssm SendCommand")))
    assert.strictEqual(run, "allow")
  })

  it("matches no other instance, no other document, and no instance it cannot see", () => {
    assert.deepStrictEqual(modes(policy, callActions(captured("ssm SendCommand to two instances"))), ["allow", "deny"])
    assert.strictEqual(mode(policy, callActions(captured("ssm SendCommand to two instances"))), "deny")
    assert.strictEqual(modes(policy, callActions(sendCommand((b) => ({ ...b, DocumentName: "AWS-RunPowerShellScript" }))))[0], "deny")
    assert.strictEqual(modes(policy, callActions(sendCommand((b) => ({ ...b, InstanceIds: ["i-0abcd"] }))))[0], "deny")
    assert.deepStrictEqual(modes(policy, callActions(captured("ssm SendCommand by tag"))), ["deny"])
    assert.strictEqual(modes(policy, callActions(sendCommand((b) => ({ ...b, Targets: [{ Key: "tag:Env", Values: ["prod"] }] }))))[0], "deny")
  })

  it("matches no named instance beside a selector, whose picks it cannot see (spar-13 §1.2)", () => {
    const tag = [{ Key: "tag:Env", Values: ["prod"] }]
    assert.strictEqual(modes(policy, callActions(sendCommand((b) => ({ ...b, Targets: tag }))))[0], "deny")
    const dev = withRules({ action: "ssm.run", account: "*", when: { document: "AWS-RunShellScript", instance: "i-dev*" }, mode: "allow" })
    assert.strictEqual(modes(dev, callActions(sendCommand((b) => ({ ...b, InstanceIds: ["i-dev1"] }))))[0], "allow")
    assert.strictEqual(modes(dev, callActions(sendCommand((b) => ({ ...b, InstanceIds: ["i-dev1"], Targets: tag }))))[0], "deny")
  })

  it("does not reach ssm.session, which names the instance too", () => {
    const wide = withRules({ action: "ssm.run", when: { instance: "i-0abc" }, mode: "allow" })
    assert.strictEqual(mode(wide, callActions(captured("ssm StartSession"))), "deny")
  })
})

describe("the rule scope", () => {
  it("matches the target's account, not the credential's", () => {
    const policy = withRules({ action: "secret.read", account, mode: "allow" })
    assert.strictEqual(mode(policy, callActions(captured("secretsmanager GetSecretValue"))), "allow")
    assert.strictEqual(mode(policy, callActions(captured("secretsmanager GetSecretValue by ARN of another account"))), "ask")
  })

  it("leaves a target by name in an unknown account while the map names no account, and doubt fails closed", () => {
    const unmapped = unmappedActions(captured("secretsmanager GetSecretValue"))
    const [read] = unmapped
    assert.isUndefined(read === undefined ? "none" : ruleFacts(read).account)
    assert.strictEqual(mode(withRules({ action: "secret.read", account, mode: "allow" }), unmapped), "ask")
    assert.strictEqual(mode(withRules({ action: "secret.read", account: other, mode: "deny" }), unmapped), "deny")
    assert.strictEqual(mode(withRules({ action: "secret.read", account: "*", mode: "allow" }), unmapped), "allow")
  })

  it("puts an action with no target in the credential's account and the call's region", () => {
    const [list] = callActions(captured("s3 ListBuckets"))
    assert.deepInclude(list === undefined ? {} : ruleFacts(list), { account, region: "us-east-1" })
    assert.strictEqual(mode(withRules({ action: "read", account: other, mode: "deny" }), callActions(captured("s3 ListBuckets"))), "allow")
    assert.strictEqual(mode(withRules({ action: "read", region: "eu-*", mode: "deny" }), callActions(captured("s3 ListBuckets"))), "allow")
    assert.strictEqual(mode(withRules({ action: "read", region: "us-*", mode: "deny" }), callActions(captured("s3 ListBuckets"))), "deny")
  })

  it("matches an S3 object's ARN, and no ARN it cannot build", () => {
    const get = withOwner(captured("s3 GetObject"), account)
    const prefix = withRules({ action: "object.read", resource: "arn:aws:s3:::my-bucket/dir/*", mode: "allow" })
    assert.strictEqual(mode(prefix, callActions(get)), "allow")
    assert.strictEqual(mode(withRules({ action: "object.read", resource: "arn:aws:s3:::my-bucket/other/*", mode: "allow" }), callActions(get)), "ask")
    // A run with a role: two targets, so no ARN, which an allow rule never matches and a deny rule does.
    const job = callActions(captured("bedrock CreateModelCustomizationJob"))
    assert.isUndefined(job[0] === undefined ? "none" : ruleFacts(job[0]).resource)
    assert.strictEqual(modes(withRules({ action: "bedrock.job_create", resource: "arn:*", mode: "allow" }), job)[0], "ask")
    assert.strictEqual(modes(withRules({ action: "bedrock.job_create", resource: "arn:*", mode: "deny" }), job)[0], "deny")
  })

  it("matches IAM names ignoring case, as IAM compares them, and other names exactly", () => {
    const create = callActions(captured("iam CreateRole with an empty Tags list"))
    assert.strictEqual(mode(withRules({ action: "iam.principal_write", when: { role: "R" }, mode: "deny" }), create), "deny")
    assert.strictEqual(mode(withRules({ action: "secret.read", when: { secret: "PROD/db" }, mode: "allow" }), callActions(captured("secretsmanager GetSecretValue"))), "ask")
  })

  it("matches an IAM ARN's name in a resource pattern ignoring case, as a condition does (spar-13 §1.4)", () => {
    const passing = (role: string) => {
      const c = captured("bedrock CreateModelCustomizationJob")
      const body: Record<string, unknown> = JSON.parse(bodyText(c))
      return callActions(withBody(c, JSON.stringify({ ...body, roleArn: `arn:aws:iam::${account}:role/${role}` }))).filter((a) => a.action === "iam.pass_role")
    }
    const deny = withRules({ action: "iam.pass_role", resource: `arn:aws:iam::${account}:role/admin*`, mode: "deny" })
    assert.deepStrictEqual(modes(deny, passing("admin")), ["deny"])
    assert.deepStrictEqual(modes(deny, passing("Admin")), ["deny"])
    assert.deepStrictEqual(modes(deny, passing("ADMIN-ops")), ["deny"])
    assert.deepStrictEqual(modes(deny, passing("ops")), ["ask"])
    const allow = withRules({ action: "iam.pass_role", account: "*", resource: `arn:aws:iam::${account}:role/ci-*`, mode: "allow" })
    assert.deepStrictEqual(modes(allow, passing("CI-deploy")), ["allow"])
    // The path is not a name: an allow matches it exactly, while a deny catches it in any case.
    const team = (mode: Mode) => withRules({ action: "iam.pass_role", account: "*", resource: `arn:aws:iam::${account}:role/team/*`, mode })
    assert.deepStrictEqual(modes(team("allow"), passing("Team/x")), ["ask"])
    assert.deepStrictEqual(modes(team("deny"), passing("Team/x")), ["deny"])
  })

  it("names one operation of write.other", () => {
    const tagging = callActions(captured("s3 PutBucketTagging"))
    assert.strictEqual(tagging[0]?.action, "write.other")
    assert.strictEqual(mode(withRules({ action: "write.other:PutBucketTagging", mode: "allow" }), tagging), "allow")
    assert.strictEqual(mode(withRules({ action: "write.other:PutBucketCors", mode: "allow" }), tagging), "ask")
  })
})

describe("a target the request does not name", () => {
  it("is in doubt for a kind the operation names: a deny on an instance prefix catches a run by tag", () => {
    const policy = withRules(
      { action: "ssm.run", when: { document: "AWS-RunShellScript" }, mode: "allow" },
      { action: "ssm.run", when: { document: "AWS-RunShellScript", instance: "i-prod*" }, mode: "deny" },
    )
    assert.deepStrictEqual(modes(policy, callActions(captured("ssm SendCommand by tag"))), ["deny"])
    assert.strictEqual(modes(policy, callActions(captured("ssm SendCommand")))[0], "allow")
    // A named instance beside a selector: the selector may pick i-prod1 (spar-13 §1.2).
    const both = sendCommand((b) => ({ ...b, InstanceIds: ["i-dev1"], Targets: [{ Key: "tag:Env", Values: ["prod"] }] }))
    assert.strictEqual(modes(policy, callActions(both))[0], "deny")
    assert.strictEqual(modes(withRules({ action: "ssm.run", when: { instance: "i-prod*" }, mode: "ask" }), callActions(both))[0], "ask")
  })

  it("is in doubt for an object a Bedrock body may name", () => {
    const actions = callActions(captured("bedrock-runtime InvokeModel naming an S3 object"))
    const unseen = actions.filter((a) => a.action === "object.read" && a.targets.bucket === undefined)
    assert.isNotEmpty(unseen)
    assert.deepStrictEqual(modes(withRules({ action: "object.read", when: { bucket: "secrets" }, mode: "deny" }), unseen), unseen.map(() => "deny"))
    assert.deepStrictEqual(modes(withRules({ action: "object.read", account: "*", when: { bucket: "public" }, mode: "allow" }), unseen), unseen.map(() => "ask"))
  })

  it("matches only `*` for a kind the operation never names", () => {
    assert.strictEqual(mode(withRules({ action: "*", when: { secret: "prod/*" }, mode: "deny" }), callActions(captured("s3 ListBuckets"))), "allow")
    assert.strictEqual(mode(withRules({ action: "iam.principal_write", when: { user: "admin" }, mode: "deny" }), callActions(captured("iam CreateRole with an empty Tags list"))), "ask")
  })
})

describe("a read that names a set", () => {
  it("allows a path read only under a rule that covers the whole path, and a deny inside it catches it", () => {
    const byPath = callActions(captured("ssm GetParametersByPath"))
    assert.strictEqual(byPath[0]?.targets.parameter?.name, "/app/*")
    assert.strictEqual(mode(withRules({ action: "parameter.read", account: "*", when: { parameter: "/app/*" }, mode: "allow" }), byPath), "allow")
    assert.strictEqual(mode(withRules({ action: "parameter.read", account: "*", when: { parameter: "/app/db" }, mode: "allow" }), byPath), "ask")
    assert.strictEqual(mode(withRules({ action: "parameter.read", account: "*", when: { parameter: "/app/db*" }, mode: "allow" }), byPath), "ask")
    assert.strictEqual(mode(withRules({ action: "parameter.read", when: { parameter: "/app/db" }, mode: "deny" }), byPath), "deny")
    assert.strictEqual(mode(withRules({ action: "parameter.read", when: { parameter: "/other/*" }, mode: "deny" }), byPath), "ask")
  })

  it("treats a filtered secret read as every name", () => {
    const filtered = callActions(captured("secretsmanager BatchGetSecretValue by filter"))
    assert.strictEqual(mode(withRules({ action: "secret.read", when: { secret: "prod/*" }, mode: "deny" }), filtered), "deny")
    assert.strictEqual(mode(withRules({ action: "secret.read", account: "*", when: { secret: "prod/*" }, mode: "allow" }), filtered), "ask")
    assert.strictEqual(mode(withRules({ action: "secret.read", account: "*", when: { secret: "*" }, mode: "allow" }), filtered), "allow")
  })
})

describe("a parameter named with a version or label (spar-14 §2.3)", () => {
  const p = withRules(
    { action: "parameter.read", account: "*", when: { parameter: "/app/*" }, mode: "allow" },
    { action: "parameter.read", when: { parameter: "/app/db" }, mode: "deny" },
    { action: "secret.read", when: { secret: "prod/db" }, mode: "deny" },
  )
  const ssmCall = (operation: string, body: object) =>
    testCall("ssm", "POST", "https://ssm.us-east-1.amazonaws.com/", {
      headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `AmazonSSM.${operation}` },
      body: JSON.stringify(body),
    })
  const at = (operation: string, body: object) => callActions(ssmCall(operation, body))
  const arn = (name: string) => `arn:aws:ssm:us-east-1:${account}:parameter${name}`

  it("matches the bare name, and keeps the version or label as a fact", () => {
    for (const name of ["/app/db", "/app/db:1", "/app/db:prod", arn("/app/db:1")]) {
      const [read] = at("GetParameter", { Name: name, WithDecryption: true })
      assert.strictEqual(read?.targets.parameter?.name, "/app/db", name)
      assert.strictEqual(mode(p, at("GetParameter", { Name: name })), "deny", name)
    }
    assert.isUndefined(at("GetParameter", { Name: "/app/db" })[0]?.facts.parameterVersion)
    assert.strictEqual(at("GetParameter", { Name: "/app/db:1" })[0]?.facts.parameterVersion, "1")
    assert.strictEqual(at("GetParameter", { Name: arn("/app/db:prod") })[0]?.facts.parameterVersion, "prod")
    assert.strictEqual(at("GetParameter", { Name: arn("/app/db:prod") })[0]?.targets.parameter?.arn, arn("/app/db"))
  })

  it("splits each name of GetParameters, the name of GetParameterHistory, and a Secrets Manager reference", () => {
    const many = at("GetParameters", { Names: ["/app/web:2", "/app/db:1"] })
    assert.deepStrictEqual(
      many.map((a) => [a.targets.parameter?.name, a.facts.parameterVersion]),
      [
        ["/app/web", "2"],
        ["/app/db", "1"],
      ],
    )
    assert.deepStrictEqual(modes(p, many), ["allow", "deny"])
    assert.strictEqual(mode(p, at("GetParameterHistory", { Name: "/app/db:1" })), "deny")
    const reference = at("GetParameter", { Name: "/aws/reference/secretsmanager/prod/db:AWSPREVIOUS" })
    assert.strictEqual(reference[0]?.targets.secret?.name, "prod/db")
    assert.strictEqual(reference[0]?.facts.parameterVersion, "AWSPREVIOUS")
    assert.strictEqual(mode(p, reference), "deny")
  })

  // spar-15 §2.1: a reference by secret ARN got the secret target `arn`, which a deny on the secret's name missed.
  it("reads a Secrets Manager reference by ARN as SecretId's ARN, and refuses one that is neither an ARN nor a name", () => {
    const named = withRules(
      { action: "secret.read", account: "*", when: { secret: "*" }, mode: "allow" },
      { action: "secret.read", when: { secret: "prod/*" }, mode: "deny" },
    )
    const secretArn = `arn:aws:secretsmanager:us-west-2:${other}:secret:prod/db-AbCdEf`
    const reference = `/aws/reference/secretsmanager/${secretArn}`
    const names: ReadonlyArray<readonly [string, string | undefined]> = [
      [reference, undefined],
      [`${reference}:AWSPREVIOUS`, "AWSPREVIOUS"],
      [`/AWS/Reference/SecretsManager/${secretArn}`, undefined],
      [`arn:aws:ssm:us-east-1:${account}:parameter${reference}:AWSPREVIOUS`, "AWSPREVIOUS"],
    ]
    for (const [name, version] of names) {
      const [read] = at("GetParameter", { Name: name })
      assert.strictEqual(read?.action, "secret.read", name)
      assert.deepStrictEqual(read?.targets.secret, { name: "prod/db-AbCdEf", arn: secretArn, account: { _tag: "Named", id: other }, region: "us-west-2", where: "Name" })
      assert.strictEqual(read?.facts.parameterVersion, version, name)
      assert.strictEqual(mode(named, at("GetParameter", { Name: name })), "deny", name)
    }
    const refusal = (name: string) =>
      Result.match(classifyAwsCall(ssmCall("GetParameter", { Name: name }), { credentialAccount: account }), {
        onFailure: (u) => u.code,
        onSuccess: () => "classified",
      })
    assert.strictEqual(refusal(`/aws/reference/secretsmanager/ARN:aws:secretsmanager:us-east-1:${account}:secret:prod/db-AbCdEf`), "bad-secret-reference")
    assert.strictEqual(refusal(`/aws/reference/secretsmanager/arn:aws:ssm:us-east-1:${account}:parameter/prod/db`), "arn-service")
    assert.strictEqual(refusal("/aws/reference/secretsmanager/arn:prod/db"), "bad-arn")
    assert.strictEqual(refusal("/aws/reference/secretsmanager/"), "bad-secret-reference")
    assert.strictEqual(refusal("/aws/reference/secretsmanager/:AWSPREVIOUS"), "bad-secret-reference")
  })
})

describe("a secret named by its full ARN (spar-16 §3)", () => {
  const fullArn = `arn:aws:secretsmanager:us-east-1:${account}:secret:prod/db-AbCdEf`
  const partialArn = `arn:aws:secretsmanager:us-east-1:${account}:secret:prod/db`
  const secretsCall = (operation: string, body: object) =>
    testCall("secretsmanager", "POST", "https://secretsmanager.us-east-1.amazonaws.com/", {
      headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `secretsmanager.${operation}` },
      body: JSON.stringify(body),
    })
  const getSecret = (id: string, more: object = {}) => callActions(secretsCall("GetSecretValue", { SecretId: id, ...more }))
  const reference = (id: string) =>
    callActions(
      testCall("ssm", "POST", "https://ssm.us-east-1.amazonaws.com/", {
        headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParameter" },
        body: JSON.stringify({ Name: `/aws/reference/secretsmanager/${id}`, WithDecryption: true }),
      }),
    )
  const anySecret: AwsRule = { action: "secret.read", account: "*", when: { secret: "*" }, mode: "allow" }
  const onProdDb = (m: Mode, action = "secret.read"): AwsPolicy =>
    withRules({ ...anySecret, action }, { action, when: { secret: "prod/db" }, mode: m })

  it("a deny or an ask on the name catches the full ARN, by SecretId, with a VersionStage, in a list and by SSM reference", () => {
    for (const actions of [
      getSecret(fullArn),
      getSecret(fullArn, { VersionStage: "AWSPREVIOUS" }),
      callActions(secretsCall("BatchGetSecretValue", { SecretIdList: [fullArn] })),
      reference(fullArn),
      reference(`${fullArn}:AWSPREVIOUS`),
    ]) {
      assert.strictEqual(actions[0]?.targets.secret?.name, "prod/db-AbCdEf")
      assert.strictEqual(mode(onProdDb("deny"), actions), "deny")
      assert.strictEqual(mode(onProdDb("ask"), actions), "ask")
    }
    for (const actions of [getSecret("prod/db"), getSecret(partialArn)]) assert.strictEqual(mode(onProdDb("deny"), actions), "deny")
    // Every Secrets Manager member that takes an ARN, not only reads.
    const put = callActions(secretsCall("PutSecretValue", { SecretId: fullArn, SecretString: "x" }))
    assert.strictEqual(mode(onProdDb("deny", "secret.write"), put), "deny")
  })

  it("a deny on the ARN without the suffix catches the full ARN by resource", () => {
    const p = withRules(anySecret, { action: "secret.read", resource: partialArn, mode: "deny" })
    for (const actions of [getSecret("prod/db"), getSecret(partialArn), getSecret(fullArn), reference(fullArn)]) assert.strictEqual(mode(p, actions), "deny")
    assert.strictEqual(mode(withRules(anySecret, { action: "secret.read", resource: fullArn, mode: "deny" }), getSecret(fullArn)), "deny")
  })

  it("an allow matches only the name as written, so a full-ARN read of an allowed name asks", () => {
    const allowName = withRules({ action: "secret.read", account: "*", when: { secret: "prod/db" }, mode: "allow" })
    assert.strictEqual(mode(allowName, getSecret("prod/db")), "allow")
    assert.strictEqual(mode(allowName, getSecret(fullArn)), "ask")
    assert.strictEqual(mode(withRules({ action: "secret.read", account: "*", resource: partialArn, mode: "allow" }), getSecret(fullArn)), "ask")
    assert.strictEqual(mode(withRules({ action: "secret.read", account: "*", when: { secret: "prod/db-AbCdEf" }, mode: "allow" }), getSecret(fullArn)), "allow")
  })

  it("a name read by name keeps its last six characters, and any six characters after the last hyphen are a suffix in an ARN", () => {
    assert.strictEqual(getSecret("prod/db-backup")[0]?.targets.secret?.name, "prod/db-backup")
    assert.strictEqual(mode(onProdDb("deny"), getSecret("prod/db-backup")), "allow")
    // By ARN, a deny cannot tell AWS's suffix from part of the name: it matches both readings.
    assert.strictEqual(mode(onProdDb("deny"), getSecret(`${partialArn}-backup`)), "deny")
    assert.strictEqual(mode(onProdDb("deny"), getSecret(`${partialArn}-a_b.c/`)), "deny")
    assert.strictEqual(mode(onProdDb("deny"), getSecret(`${partialArn}-AbCdE`)), "allow")
    assert.strictEqual(mode(onProdDb("deny"), getSecret(`${partialArn}-AbCdEfG`)), "allow")
  })
})

describe("a secret ARN that names no secret, and a reference version with a colon (spar-16 §2)", () => {
  const refusal = (c: ReadableCall) =>
    Result.match(classifyAwsCall(c, { credentialAccount: account }), { onFailure: (u) => u.code, onSuccess: () => "classified" })
  const ssmGet = (name: string) =>
    testCall("ssm", "POST", "https://ssm.us-east-1.amazonaws.com/", {
      headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParameter" },
      body: JSON.stringify({ Name: name }),
    })
  const getSecret = (id: string) =>
    testCall("secretsmanager", "POST", "https://secretsmanager.us-east-1.amazonaws.com/", {
      headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "secretsmanager.GetSecretValue" },
      body: JSON.stringify({ SecretId: id }),
    })

  it("refuses a secret ARN with an empty name, as SecretId and after the reference prefix", () => {
    for (const id of [`arn:aws:secretsmanager:us-east-1:${account}:secret`, `arn:aws:secretsmanager:us-east-1:${account}:secret:`]) {
      assert.strictEqual(refusal(getSecret(id)), "bad-arn", id)
      assert.strictEqual(refusal(ssmGet(`/aws/reference/secretsmanager/${id}`)), "bad-arn", id)
    }
  })

  it("refuses a reference whose version or label holds a colon", () => {
    assert.strictEqual(refusal(ssmGet("/aws/reference/secretsmanager/a:b:c")), "bad-secret-reference")
    assert.strictEqual(refusal(ssmGet(`/aws/reference/secretsmanager/arn:aws:secretsmanager:us-east-1:${account}:secret:a-AbCdEf:b:c`)), "bad-secret-reference")
    assert.strictEqual(refusal(ssmGet("/aws/reference/secretsmanager/a:b")), "classified")
  })
})

describe("the S3 owner rule", () => {
  // `account: "*"` ranks each rule above the default `ask`, which would otherwise tie with it.
  const named = withRules({ action: "object.put", account: "*", when: { bucket: "my-bucket" }, mode: "allow" })
  const any = { action: "object.put", account: "*", mode: "allow" } as const

  it("lets a rule that names a bucket allow only when the bucket's expected owner is the credential's account", () => {
    assert.strictEqual(mode(named, callActions(withOwner(captured("s3 PutObject"), account))), "allow")
    assert.strictEqual(mode(named, callActions(captured("s3 PutObject"))), "ask")
    assert.strictEqual(mode(named, callActions(withOwner(captured("s3 PutObject"), other))), "ask")
    assert.strictEqual(mode(named, unmappedActions(withOwner(captured("s3 PutObject"), account))), "ask")
  })

  it("asks rather than falling through to a wider allow, and leaves a deny rule naming the bucket in force", () => {
    const wider = withRules(any, { action: "object.put", account: "*", when: { bucket: "my-bucket" }, mode: "allow" })
    assert.strictEqual(mode(wider, callActions(captured("s3 PutObject"))), "ask")
    const denied = withRules(any, { action: "object.put", account: "*", when: { bucket: "my-bucket" }, mode: "deny" })
    assert.strictEqual(mode(denied, callActions(withOwner(captured("s3 PutObject"), other))), "deny")
    // A rule that names no bucket is not under the rule.
    assert.strictEqual(mode(withRules(any), callActions(captured("s3 PutObject"))), "allow")
  })
})

describe("the S3 owner rule on a destination (spar-13 §1.3)", () => {
  const exportFrom = withRules(
    { action: "bucket.export_write", account: "*", when: { bucket: "my-bucket" }, mode: "allow" },
    { action: "iam.pass_role", account: "*", mode: "allow" },
  )
  const replication = (account: string | undefined) => {
    const c = withOwner(captured("s3 PutBucketReplication"), account ?? other)
    const owner = account === undefined ? "" : `<Account>${account}</Account>`
    return withBody(c, bodyText(c).replace("<Account>210987654321</Account>", owner))
  }
  const exportMode = (c: ReadableCall) => evaluateAws(exportFrom, { agentId: "laptop", actions: callActions(c) }).actions.find((d) => d.action.action === "bucket.export_write")?.mode

  it("asks for a replication to a bucket in another or an unknown account under a rule that names only the source", () => {
    assert.strictEqual(exportMode(withOwner(replication(account), account)), "allow")
    assert.strictEqual(exportMode(withOwner(replication(other), account)), "ask")
    assert.strictEqual(exportMode(withOwner(replication(undefined), account)), "ask")
  })
})

describe("the credential map", () => {
  const policy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }

  it("gives the one candidate its account, and refuses a call with several", () => {
    assert.strictEqual(callAccount(policy, ["aws-main"]), account)
    assert.isUndefined(callAccount(policy, ["aws-other"]))
    assert.deepStrictEqual(awsCredentialChoice(policy, ["aws-main"]), { _tag: "Chosen", credential: { id: "aws-main", account } })
    assert.deepStrictEqual(awsCredentialChoice(policy, ["aws-other"]), { _tag: "Chosen", credential: { id: "aws-other" } })
    const refused = awsCredentialChoice(policy, ["aws-main", "aws-other"])
    assert.strictEqual(refused._tag, "Refused")
    if (refused._tag === "Refused") {
      assert.include(refused.message, "access key ID placeholder")
      assert.notInclude(refused.message, "own hosts")
    }
  })

  it("maps each credential once", () => {
    assert.isFalse(Schema.is(AwsPolicy)({ ...policy, credentials: [{ credential: "aws-main", account }, { credential: "aws-main", account: other }] }))
    assert.isTrue(Schema.is(AwsPolicy)({ ...policy, credentials: [{ credential: "a", account }, { credential: "b", account }] }))
  })
})

describe("workload identity provider and template ARNs", () => {
  const queryCall = (service: "iam" | "sts", version: string, action: string, params: Record<string, string>): ReadableCall =>
    testCall(service, "POST", `https://${service}.amazonaws.com/`, {
      headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
      body: Object.entries({ Action: action, Version: version, ...params })
        .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
        .join("&"),
    })
  const iamCall = (action: string, params: Record<string, string>) => queryCall("iam", "2010-05-08", action, params)
  const stsCall = (action: string, params: Record<string, string>) => queryCall("sts", "2011-06-15", action, params)
  const firstFacts = (actions: ReadonlyArray<AwsCallAction>) => {
    const [first] = actions
    if (first === undefined) throw new Error("expected at least one action")
    return ruleFacts(first)
  }
  const org = "o-abc123def4"

  it("extracts provider and template ARN targets and treats organization-scoped ARNs as unknown accounts", () => {
    const allowSame = withRules({ action: "iam.federation_remove", account, mode: "allow" })
    const denySame = withRules({ action: "iam.federation_remove", account, mode: "deny" })
    const cases: ReadonlyArray<readonly [action: string, member: string, resourceType: string]> = [
      ["DeleteWorkloadIdentityProvider", "WorkloadIdentityProviderArn", "workload-identity-provider"],
      ["DeleteWorkloadIdentityTemplate", "WorkloadIdentityTemplateArn", "workload-identity-template"],
    ]
    for (const [action, member, resourceType] of cases) {
      const ownArn = `arn:aws:iam::${account}:${resourceType}/wip-1`
      const otherArn = `arn:aws:iam::${other}:${resourceType}/wip-1`
      const orgArn = `arn:aws:iam::${org}:${resourceType}/wip-1`

      const own = classified(iamCall(action, { [member]: ownArn }), account)
      const ownActions = awsCallActions(own, account)
      assert.strictEqual(firstFacts(ownActions).account, account)
      assert.strictEqual(firstFacts(ownActions).resource, ownArn)
      assert.isFalse(own.findings.some((f) => f.kind === "other-account"))
      assert.strictEqual(mode(allowSame, ownActions), "allow")

      const cross = classified(iamCall(action, { [member]: otherArn }), account)
      const crossActions = awsCallActions(cross, account)
      assert.strictEqual(firstFacts(crossActions).account, other)
      assert.strictEqual(firstFacts(crossActions).resource, otherArn)
      assert.isTrue(cross.findings.some((f) => f.kind === "other-account" && f.account === other))
      assert.strictEqual(mode(allowSame, crossActions), "ask")

      const orgScoped = classified(iamCall(action, { [member]: orgArn }), account)
      const orgActions = awsCallActions(orgScoped, account)
      assert.isUndefined(firstFacts(orgActions).account)
      assert.strictEqual(firstFacts(orgActions).resource, orgArn)
      assert.isTrue(orgScoped.findings.some((f) => f.kind === "other-account" && f.account === org))
      assert.strictEqual(mode(allowSame, orgActions), "ask")
      assert.strictEqual(mode(denySame, orgActions), "deny")
    }
  })

  it("extracts ProviderArn on sts GetTrustBundles and fails closed for organization-scoped ARNs", () => {
    const denyOwn = withRules({ action: "read", account, mode: "deny" })
    const denyOther = withRules({ action: "read", account: other, mode: "deny" })
    const ownArn = `arn:aws:iam::${account}:workload-identity-provider/wip-1`
    const otherArn = `arn:aws:iam::${other}:workload-identity-provider/wip-1`
    const orgArn = `arn:aws:iam::${org}:workload-identity-provider/wip-1`

    assert.strictEqual(mode(denyOwn, callActions(stsCall("GetTrustBundles", { ProviderArn: ownArn }))), "deny")
    assert.strictEqual(mode(denyOther, callActions(stsCall("GetTrustBundles", { ProviderArn: ownArn }))), "allow")
    assert.strictEqual(mode(denyOwn, callActions(stsCall("GetTrustBundles", { ProviderArn: otherArn }))), "allow")
    assert.strictEqual(mode(denyOther, callActions(stsCall("GetTrustBundles", { ProviderArn: otherArn }))), "deny")

    const orgScoped = classified(stsCall("GetTrustBundles", { ProviderArn: orgArn }), account)
    const orgActions = awsCallActions(orgScoped, account)
    assert.isUndefined(firstFacts(orgActions).account)
    assert.strictEqual(firstFacts(orgActions).resource, orgArn)
    assert.isTrue(orgScoped.findings.some((f) => f.kind === "other-account" && f.account === org))
    assert.strictEqual(mode(denyOwn, orgActions), "deny")
  })

  it("inspects AttestationPolicy as an IAM policy document", () => {
    const doc = JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole", Resource: "*" }],
    })
    const res = classified(
      iamCall("PutWorkloadIdentityTemplateAttestationPolicy", {
        WorkloadIdentityTemplateArn: `arn:aws:iam::${account}:workload-identity-template/wit-1`,
        AttestationPolicy: doc,
      }),
      account,
    )
    assert.isTrue(res.findings.some((f) => f.kind === "any-principal"))
  })
})
