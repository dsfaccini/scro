/**
 * EC2 Query API (`ec2`) and Service Quotas (`servicequotas`) parsing,
 * classification, DryRun probes, PassRole handling, approval findings,
 * redaction of UserData, intent/presenter output, and policy evaluation.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Base64, Base64Url } from "effect/encoding"
import { utf8 } from "../digest"
import type { AuthorizeRequest } from "../authorize-request"
import { ruleSentence } from "../sentence"
import { type AwsActionName, awsActionNames, awsActions, neverFetchRows } from "./actions"
import { classifyAwsCall } from "./classify"
import { awsFactsCovered } from "./grant"
import { buildAwsIntent, findingText, gatherAwsIntent, triggeredLoopholes } from "./intent"
import { awsCallActions, awsDefaultPolicy, type AwsPolicy, evaluateAws } from "./policy"
import { awsPresenter } from "./present"
import { type ReadableCall, readAwsCall } from "./read"
import { awsReachWords } from "./reach-words"

const encodeBody = (text: string): string => Base64Url.encode(utf8(text))
const encodeBase64 = (text: string): string => Base64.encode(utf8(text))
const encodeForm = (params: Readonly<Record<string, string>>): string =>
  Object.entries(params)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&")

const account = "123456789012"
const region = "us-east-1"
const ec2Version = "2016-11-15"
const formType = "application/x-www-form-urlencoded; charset=utf-8"

const ec2Call = (
  params: Readonly<Record<string, string>>,
  overrides: Partial<ReadableCall> = {},
): ReadableCall => {
  const form = encodeForm({ Version: ec2Version, ...params })
  return {
    method: "POST",
    url: `https://ec2.${region}.amazonaws.com/`,
    headers: { "content-type": formType },
    body_b64: encodeBody(form),
    body_truncated: false,
    signing: { service: "ec2", region, service_model: "ec2" },
    ...overrides,
  }
}

const rawEc2Call = (body: string, overrides: Partial<ReadableCall> = {}): ReadableCall => ({
  method: "POST",
  url: `https://ec2.${region}.amazonaws.com/`,
  headers: { "content-type": formType },
  body_b64: encodeBody(body),
  body_truncated: false,
  signing: { service: "ec2", region, service_model: "ec2" },
  ...overrides,
})

const sqCall = (
  operation: string,
  payload: Readonly<Record<string, unknown>>,
  overrides: Partial<ReadableCall> = {},
): ReadableCall => ({
  method: "POST",
  url: `https://servicequotas.${region}.amazonaws.com/`,
  headers: {
    "content-type": "application/x-amz-json-1.1",
    "x-amz-target": `ServiceQuotasV20190624.${operation}`,
  },
  body_b64: encodeBody(JSON.stringify(payload)),
  body_truncated: false,
  signing: { service: "servicequotas", region, service_model: "servicequotas" },
  ...overrides,
})

const classifyOk = (call: ReadableCall) => {
  const res = classifyAwsCall(call, { credentialAccount: account })
  if (Result.isFailure(res)) throw new Error(`Expected classification, got ${res.failure.code}: ${res.failure.message}`)
  return res.success
}

const policy: AwsPolicy = {
  ...awsDefaultPolicy,
  credentials: [{ credential: "aws-main", account }],
}

describe("EC2 protocol reader", () => {
  it("reads capitalized locationName fields, queryName overrides, and 1-indexed lists without .member.", () => {
    const read = readAwsCall(
      ec2Call({
        Action: "RunInstances",
        ImageId: "ami-0123456789abcdef0",
        InstanceType: "c7a.2xlarge",
        MinCount: "1",
        MaxCount: "1",
        SubnetId: "subnet-0123456789abcdef0",
        "NetworkInterface.1.DeviceIndex": "0",
        "NetworkInterface.1.SubnetId": "subnet-0123456789abcdef0",
        "NetworkInterface.1.Ipv6Addresses.1.Ipv6Address": "2001:db8::1",
        "NetworkInterface.1.PrivateIpAddresses.1.PrivateIpAddress": "10.0.1.10",
        "NetworkInterface.1.PrivateIpAddresses.1.Primary": "true",
      }),
    )
    assert.isTrue(Result.isSuccess(read))
    if (Result.isFailure(read)) return
    assert.strictEqual(read.success.operation.name, "RunInstances")
    assert.strictEqual(read.success.members["ImageId"], "ami-0123456789abcdef0")
    assert.strictEqual(read.success.members["MinCount"], 1)
  })

  it("refuses malformed, ambiguous, or unsupported EC2 requests fail-closed", () => {
    const cases: ReadonlyArray<readonly [string, ReadableCall, string]> = [
      ["member wrapper rejected", ec2Call({ Action: "TerminateInstances", "InstanceId.member.1": "i-123" }), "bad-value"],
      ["lowercase dryRun rejected", ec2Call({ Action: "DescribeInstances", dryRun: "true" }), "case-variant"],
      ["wrong Version rejected", ec2Call({ Action: "DescribeInstances", Version: "2010-05-08" }), "version-mismatch"],
      ["unknown operation rejected", ec2Call({ Action: "NoSuchEc2Op" }), "unknown-operation"],
      ["duplicate parameter rejected", rawEc2Call("Action=DescribeInstances&Action=DescribeInstances&Version=2016-11-15"), "repeated-name"],
      ["boolean case variant rejected", ec2Call({ Action: "DescribeInstances", DryRun: "True" }), "bad-value"],
      ["query string rejected", ec2Call({ Action: "DescribeInstances" }, { url: `https://ec2.${region}.amazonaws.com/?Action=DescribeInstances` }), "query-string"],
      ["x-amz-target rejected", ec2Call({ Action: "DescribeInstances" }, { headers: { "content-type": formType, "x-amz-target": "EC2.DescribeInstances" } }), "x-amz-target"],
      ["wrong method rejected", ec2Call({ Action: "DescribeInstances" }, { method: "GET" }), "bad-url"],
      ["wrong content-type rejected", ec2Call({ Action: "DescribeInstances" }, { headers: { "content-type": "application/json" } }), "content-type"],
      ["truncated body rejected", ec2Call({ Action: "DescribeInstances" }, { body_truncated: true }), "body-truncated"],
      ["empty list scalar rejected", rawEc2Call("Action=TerminateInstances&Version=2016-11-15&InstanceId="), "bad-value"],
    ]
    for (const [name, call, code] of cases) {
      const res = readAwsCall(call)
      assert.isTrue(Result.isFailure(res), `${name}: expected failure`)
      if (Result.isFailure(res)) assert.strictEqual(res.failure.code, code, name)
    }
  })
})

describe("EC2 classification, DryRun, and findings", () => {
  it("classifies EC2 reads as allow and sensitive reads as ec2.data_read (ask, never fetch)", () => {
    for (const params of [
      { Action: "DescribeInstances", "InstanceId.1": "i-0123456789abcdef0" },
      { Action: "DescribeImages", "ImageId.1": "ami-0123456789abcdef0" },
      { Action: "DescribeSecurityGroups" },
      { Action: "GetInstanceTpmEkPub", InstanceId: "i-0123456789abcdef0", KeyType: "rsa-2048", KeyFormat: "der" },
    ]) {
      const c = classifyOk(ec2Call(params))
      assert.strictEqual(c.actions[0]?.action, "read", params.Action)
      assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(c, account) }).mode, "allow", params.Action)
    }

    assert.isTrue(neverFetchRows.includes("ec2.data_read"))
    for (const params of [
      { Action: "GetPasswordData", InstanceId: "i-0123456789abcdef0" },
      { Action: "GetConsoleOutput", InstanceId: "i-0123456789abcdef0" },
      { Action: "GetLaunchTemplateData", InstanceId: "i-0123456789abcdef0" },
      { Action: "DescribeLaunchTemplateVersions" },
      { Action: "DescribeVpnConnections" },
    ]) {
      const c = classifyOk(ec2Call(params))
      assert.strictEqual(c.actions[0]?.action, "ec2.data_read", params.Action)
      assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(c, account) }).mode, "ask", params.Action)
    }
  })

  it("treats DryRun=true as read with dryRun fact and skips iam.pass_role; never covers a real write", () => {
    const dry = classifyOk(
      ec2Call({
        Action: "RunInstances",
        ImageId: "ami-0123456789abcdef0",
        InstanceType: "c7a.2xlarge",
        MinCount: "1",
        MaxCount: "1",
        DryRun: "true",
        "IamInstanceProfile.Name": "app-profile",
      }),
    )
    assert.deepStrictEqual(
      dry.actions.map((a) => ({ action: a.action, dryRun: a.facts.dryRun })),
      [{ action: "read", dryRun: true }],
    )
    assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(dry, account) }).mode, "allow")
    assert.isFalse(awsFactsCovered({ dryRun: true }, {}))

    const termDry = classifyOk(ec2Call({ Action: "TerminateInstances", "InstanceId.1": "i-123", DryRun: "true" }))
    assert.strictEqual(termDry.actions[0]?.action, "read")
    assert.strictEqual(termDry.actions[0]?.targets.instance?.name, "i-123")

    const real = classifyOk(ec2Call({ Action: "TerminateInstances", "InstanceId.1": "i-123", DryRun: "false" }))
    assert.strictEqual(real.actions[0]?.action, "ec2.instance_write")
    assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(real, account) }).mode, "ask")
  })

  it("classifies core EC2 write operations into their actions and keeps CreateKeyPair denied", () => {
    const cases: ReadonlyArray<readonly [Record<string, string>, string, "ask" | "deny"]> = [
      [{ Action: "RunInstances", ImageId: "ami-1", InstanceType: "m7a.large", MinCount: "1", MaxCount: "1" }, "ec2.instance_write", "ask"],
      [{ Action: "StartInstances", "InstanceId.1": "i-1" }, "ec2.instance_write", "ask"],
      [{ Action: "StopInstances", "InstanceId.1": "i-1" }, "ec2.instance_write", "ask"],
      [{ Action: "TerminateInstances", "InstanceId.1": "i-1" }, "ec2.instance_write", "ask"],
      [{ Action: "CreateTags", "ResourceId.1": "i-1", "Tag.1.Key": "env", "Tag.1.Value": "dev" }, "ec2.tag_write", "ask"],
      [{ Action: "CreateSecurityGroup", GroupName: "web", GroupDescription: "web sg" }, "ec2.network_write", "ask"],
      [{ Action: "AuthorizeSecurityGroupIngress", GroupId: "sg-1", IpProtocol: "tcp", FromPort: "443", ToPort: "443", CidrIp: "10.0.0.0/8" }, "ec2.network_write", "ask"],
      [{ Action: "AllocateAddress", Domain: "vpc" }, "ec2.network_write", "ask"],
      [{ Action: "AssociateAddress", AllocationId: "eipalloc-1", InstanceId: "i-1" }, "ec2.network_write", "ask"],
      [{ Action: "CreateVolume", AvailabilityZone: "us-east-1a", Size: "20" }, "ec2.storage_write", "ask"],
      [{ Action: "CreateSnapshot", VolumeId: "vol-1" }, "ec2.storage_write", "ask"],
      [{ Action: "CopySnapshot", SourceRegion: "us-west-2", SourceSnapshotId: "snap-1" }, "ec2.storage_write", "ask"],
      [{ Action: "RegisterImage", Name: "my-ami" }, "ec2.storage_write", "ask"],
      [{ Action: "CopyImage", Name: "copy-ami", SourceImageId: "ami-1", SourceRegion: "us-west-2" }, "ec2.storage_write", "ask"],
      [{ Action: "ImportKeyPair", KeyName: "dev", PublicKeyMaterial: encodeBase64("ssh-ed25519 AAAA test") }, "ec2.key_pair_write", "ask"],
      [{ Action: "CreateKeyPair", KeyName: "minted" }, "ec2.key_pair_mint", "deny"],
      [{ Action: "DisableSnapshotBlockPublicAccess" }, "ec2.policy_write", "ask"],
    ]
    for (const [params, wantAction, wantMode] of cases) {
      const c = classifyOk(ec2Call(params))
      assert.strictEqual(c.actions[0]?.action, wantAction, params["Action"])
      assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(c, account) }).mode, wantMode, params["Action"])
    }
    assert.isFalse(awsActions["ec2.key_pair_mint"].locked)
    assert.isDefined(awsActions["ec2.key_pair_mint"].loophole)
    assert.isTrue(awsActions["iam.policy_grant"].locked)
    assert.isTrue(awsActions["iam.credential_write"].locked)
    assert.isTrue(awsActions["sts.credential_mint"].locked)
  })

  it("emits iam.pass_role for instance profiles and flow log roles", () => {
    const withProfile = classifyOk(
      ec2Call({
        Action: "RunInstances",
        ImageId: "ami-1",
        MinCount: "1",
        MaxCount: "1",
        "IamInstanceProfile.Name": "node-profile",
      }),
    )
    const pass = withProfile.actions.find((a) => a.action === "iam.pass_role")
    assert.isDefined(pass)
    assert.strictEqual(pass?.facts.unplacedRole, "the IAM role attached to IamInstanceProfile")

    const assoc = classifyOk(
      ec2Call({
        Action: "AssociateIamInstanceProfile",
        InstanceId: "i-1",
        "IamInstanceProfile.Name": "node-profile",
      }),
    )
    assert.isDefined(assoc.actions.find((a) => a.action === "iam.pass_role"))

    const flow = classifyOk(
      ec2Call({
        Action: "CreateFlowLogs",
        ResourceType: "VPC",
        "ResourceId.1": "vpc-1",
        TrafficType: "ALL",
        LogGroupName: "/vpc/flow",
        DeliverLogsPermissionArn: `arn:aws:iam::${account}:role/flow-logs`,
      }),
    )
    assert.strictEqual(flow.actions.find((a) => a.action === "iam.pass_role")?.targets.role?.name, "flow-logs")
  })

  it("redacts UserData while surfacing findings for UserData, IMDSv1, DeleteOnTermination, and SEV-SNP fields in intent", async () => {
    const secretMarker = "SUPER_SECRET_USERDATA_TOKEN_987"
    const userData = encodeBase64(`#!/bin/bash\necho ${secretMarker}\n`)
    const call = ec2Call({
      Action: "RunInstances",
      ImageId: "ami-0123456789abcdef0",
      InstanceType: "m7a.2xlarge",
      MinCount: "1",
      MaxCount: "1",
      SubnetId: "subnet-0123456789abcdef0",
      KeyName: "deploy-key",
      UserData: userData,
      "CpuOptions.AmdSevSnp": "enabled",
      "MetadataOptions.HttpTokens": "optional",
      "BlockDeviceMapping.1.DeviceName": "/dev/xvda",
      "BlockDeviceMapping.1.Ebs.DeleteOnTermination": "true",
      "SecurityGroupId.1": "sg-0123456789abcdef0",
    })
    const c = classifyOk(call)
    assert.isFalse(JSON.stringify(c).includes(secretMarker))
    assert.isFalse(JSON.stringify(c).includes(userData))
    assert.isTrue(c.findings.some((f) => f.kind === "user-data-present" && f.bytes === utf8(userData).length))
    assert.isTrue(c.findings.some((f) => f.kind === "imds-v1-allowed"))
    assert.isTrue(c.findings.some((f) => f.kind === "delete-on-termination" && f.enabled === true))

    const decision = evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(c, account) })
    const credentialIds: readonly [string, ...string[]] = ["aws-main"]
    const authReq: AuthorizeRequest = {
      ...call,
      request_id: "req_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "127.0.0.1",
      credential_ids: credentialIds,
      credential_stamps: { "aws-main": "stamp1" },
      body_sha256: "0".repeat(64),
    }
    const gathered = await Effect.runPromise(gatherAwsIntent(authReq, decision, policy))
    assert.isFalse(JSON.stringify(gathered).includes(secretMarker))
    assert.strictEqual(c.actions[0]?.targets.keyPair?.name, "deploy-key")
    assert.strictEqual(c.actions[0]?.targets.image?.name, "ami-0123456789abcdef0")
    assert.strictEqual(c.actions[0]?.targets.subnet?.name, "subnet-0123456789abcdef0")
    assert.isTrue(gathered.facts.some((f) => f.label === "CpuOptions" && f.value.includes("enabled")))
    assert.isTrue(gathered.facts.some((f) => f.label === "Finding: UserData present"))
    assert.isTrue(gathered.facts.some((f) => f.label === "Finding: IMDSv1 allowed"))
    assert.isTrue(gathered.facts.some((f) => f.label === "Finding: DeleteOnTermination"))

    const intent = buildAwsIntent({
      call: authReq,
      url: call.url,
      decision,
      gathered,
      credential: { id: "aws-main", account },
      bodyHmac: "hmac",
    })
    const view = awsPresenter.approval(intent)
    assert.isTrue(view.some((s) => s.title === "What scro found in the request" && s.items.length >= 3))

    const hardened = classifyOk(
      ec2Call({
        Action: "RunInstances",
        ImageId: "ami-1",
        MinCount: "1",
        MaxCount: "1",
        "MetadataOptions.HttpTokens": "required",
        "BlockDeviceMapping.1.DeviceName": "/dev/xvda",
        "BlockDeviceMapping.1.Ebs.DeleteOnTermination": "false",
      }),
    )
    assert.isFalse(hardened.findings.some((f) => f.kind === "imds-v1-allowed"))
    assert.isFalse(hardened.findings.some((f) => f.kind === "user-data-present"))
    assert.isTrue(hardened.findings.some((f) => f.kind === "delete-on-termination" && f.enabled === false))
  })

  it("flags 0.0.0.0/0 and ::/0 ingress and public AMI/snapshot sharing", () => {
    const open = classifyOk(
      ec2Call({
        Action: "AuthorizeSecurityGroupIngress",
        GroupId: "sg-0123456789abcdef0",
        "IpPermissions.1.IpProtocol": "tcp",
        "IpPermissions.1.FromPort": "22",
        "IpPermissions.1.ToPort": "22",
        "IpPermissions.1.IpRanges.1.CidrIp": "0.0.0.0/0",
        "IpPermissions.2.IpProtocol": "-1",
        "IpPermissions.2.Ipv6Ranges.1.CidrIpv6": "::/0",
      }),
    )
    assert.strictEqual(open.findings.filter((f) => f.kind === "public-ingress").length, 2)
    assert.deepStrictEqual(triggeredLoopholes(["ec2.network_write"], open.findings), ["ec2.network_write"])
    const f0 = open.findings.find((f) => f.kind === "public-ingress" && f.cidr === "0.0.0.0/0")
    assert.isDefined(f0)
    if (f0 !== undefined) assert.include(findingText(f0).text, "0.0.0.0/0 tcp port 22")

    const restricted = classifyOk(
      ec2Call({
        Action: "AuthorizeSecurityGroupIngress",
        GroupId: "sg-0123456789abcdef0",
        "IpPermissions.1.IpProtocol": "tcp",
        "IpPermissions.1.FromPort": "443",
        "IpPermissions.1.ToPort": "443",
        "IpPermissions.1.IpRanges.1.CidrIp": "10.0.0.0/8",
      }),
    )
    assert.deepStrictEqual(restricted.findings, [])
    assert.deepStrictEqual(triggeredLoopholes(["ec2.network_write"], restricted.findings), [])

    const modRules = classifyOk(
      ec2Call({
        Action: "ModifySecurityGroupRules",
        GroupId: "sg-0123456789abcdef0",
        "SecurityGroupRule.1.SecurityGroupRuleId": "sgr-123",
        "SecurityGroupRule.1.SecurityGroupRule.IpProtocol": "tcp",
        "SecurityGroupRule.1.SecurityGroupRule.FromPort": "22",
        "SecurityGroupRule.1.SecurityGroupRule.ToPort": "22",
        "SecurityGroupRule.1.SecurityGroupRule.CidrIpv4": "0.0.0.0/0",
      }),
    )
    assert.isTrue(modRules.findings.some((f) => f.kind === "public-ingress" && f.cidr === "0.0.0.0/0"))

    const pubAmi = classifyOk(
      ec2Call({
        Action: "ModifyImageAttribute",
        ImageId: "ami-1",
        "LaunchPermission.Add.1.Group": "all",
      }),
    )
    assert.strictEqual(pubAmi.actions[0]?.action, "ec2.policy_write")
    assert.isTrue(pubAmi.findings.some((f) => f.kind === "public-ami-or-snapshot"))

    const pubSnap = classifyOk(ec2Call({ Action: "DisableSnapshotBlockPublicAccess" }))
    assert.strictEqual(pubSnap.actions[0]?.action, "ec2.policy_write")
    assert.isTrue(pubSnap.findings.some((f) => f.kind === "public-ami-or-snapshot"))
  })

  it("extracts EC2 target IDs across network, storage, key pair, tag, and policy operations", () => {
    assert.strictEqual(
      classifyOk(ec2Call({ Action: "AuthorizeSecurityGroupIngress", GroupId: "sg-1", IpProtocol: "tcp", FromPort: "443", ToPort: "443", CidrIp: "10.0.0.0/8" }))
        .actions[0]?.targets.securityGroup?.name,
      "sg-1",
    )
    assert.strictEqual(
      classifyOk(ec2Call({ Action: "DeleteVpc", VpcId: "vpc-1" })).actions[0]?.targets.vpc?.name,
      "vpc-1",
    )
    assert.strictEqual(
      classifyOk(ec2Call({ Action: "DeleteSubnet", SubnetId: "subnet-1" })).actions[0]?.targets.subnet?.name,
      "subnet-1",
    )
    assert.strictEqual(
      classifyOk(ec2Call({ Action: "CreateSnapshot", VolumeId: "vol-1" })).actions[0]?.targets.volume?.name,
      "vol-1",
    )
    assert.strictEqual(
      classifyOk(ec2Call({ Action: "DeleteSnapshot", SnapshotId: "snap-1" })).actions[0]?.targets.snapshot?.name,
      "snap-1",
    )
    assert.strictEqual(
      classifyOk(ec2Call({ Action: "ModifyImageAttribute", ImageId: "ami-1", "LaunchPermission.Add.1.Group": "all" }))
        .actions[0]?.targets.image?.name,
      "ami-1",
    )
    assert.strictEqual(
      classifyOk(ec2Call({ Action: "ImportKeyPair", KeyName: "dev-key", PublicKeyMaterial: encodeBase64("ssh-ed25519 AAAA test") }))
        .actions[0]?.targets.keyPair?.name,
      "dev-key",
    )
    assert.strictEqual(
      classifyOk(ec2Call({ Action: "DeleteKeyPair", KeyPairId: "key-0123456789abcdef0" })).actions[0]?.targets.keyPair?.name,
      "key-0123456789abcdef0",
    )
    const tagged = classifyOk(
      ec2Call({ Action: "CreateTags", "ResourceId.1": "i-1", "ResourceId.2": "vol-2", "Tag.1.Key": "env", "Tag.1.Value": "dev" }),
    )
    assert.deepStrictEqual(
      tagged.actions.map((a) => a.targets.resource?.name),
      ["i-1", "vol-2"],
    )
    // ModifyInstancePlacement.GroupId is a PlacementGroupId, not a security group.
    const placement = classifyOk(ec2Call({ Action: "ModifyInstancePlacement", InstanceId: "i-1", GroupId: "pg-123" }))
    assert.strictEqual(placement.actions[0]?.targets.instance?.name, "i-1")
    assert.isUndefined(placement.actions[0]?.targets.securityGroup)
  })
})

describe("Service Quotas classification", () => {
  it("allows GetServiceQuota and ListServiceQuotas and asks on RequestServiceQuotaIncrease", () => {
    const get = classifyOk(sqCall("GetServiceQuota", { ServiceCode: "ec2", QuotaCode: "L-1216C47A" }))
    assert.strictEqual(get.actions[0]?.action, "read")
    assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(get, account) }).mode, "allow")

    const list = classifyOk(sqCall("ListServiceQuotas", { ServiceCode: "ec2" }))
    assert.strictEqual(list.actions[0]?.action, "read")
    assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(list, account) }).mode, "allow")

    const inc = classifyOk(sqCall("RequestServiceQuotaIncrease", { ServiceCode: "ec2", QuotaCode: "L-1216C47A", DesiredValue: 64 }))
    assert.strictEqual(inc.actions[0]?.action, "write.other")
    assert.strictEqual(inc.actions[0]?.operation, "RequestServiceQuotaIncrease")
    assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: awsCallActions(inc, account) }).mode, "ask")
  })

  it("refuses wrong target prefix or malformed JSON", () => {
    const badPrefix = readAwsCall(
      sqCall("GetServiceQuota", { ServiceCode: "ec2", QuotaCode: "L-1" }, {
        headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetServiceQuota" },
      }),
    )
    assert.isTrue(Result.isFailure(badPrefix))
    const dup = readAwsCall(
      sqCall("ListServiceQuotas", {}, { body_b64: encodeBody('{"ServiceCode":"ec2","ServiceCode":"s3"}') }),
    )
    assert.isTrue(Result.isFailure(dup))
  })

  it("has words of its own for each EC2 action, on an instance and in an account", () => {
    const said = (action: AwsActionName, where: string) =>
      ruleSentence(action, `do ${action} on ${where}`, awsReachWords[action])
        .map((part) => part.text)
        .join("")
    for (const action of awsActionNames.filter((name) => name.startsWith("ec2."))) assert.isDefined(awsReachWords[action], action)
    assert.strictEqual(
      said("ec2.storage_write", "arn:aws:ec2:us-east-1:123456789012:instance/i-1"),
      "attach any volume to, detach any volume from, fail over volumes on, or reboot and create any machine image of arn:aws:ec2:us-east-1:123456789012:instance/i-1",
    )
    assert.strictEqual(said("ec2.key_pair_write", "any target in account 123456789012"), "import or delete any SSH key pair in account 123456789012")
  })
})
