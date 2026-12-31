/**
 * The AWS gate's action table (`gate/docs/design/aws-gate.md` §2, §6): each
 * action's default mode, grant cap, loophole warning and whether it is
 * locked. Which operations land in which action is `operation-actions.ts`.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"
import type { AwsTargetKind } from "./classify/targets"

export type AwsActionName =
  | "read"
  | "object.read"
  | "secret.read"
  | "parameter.read"
  | "ssm.data_read"
  | "bedrock.invoke"
  | "bedrock.async_invoke"
  | "bedrock.job_create"
  | "bedrock.spend_commit"
  | "bedrock.logging_write"
  | "bedrock.guardrail_write"
  | "iam.pass_role"
  | "iam.principal_write"
  | "iam.policy_create"
  | "iam.policy_revoke"
  | "iam.policy_grant"
  | "iam.credential_write"
  | "iam.credential_remove"
  | "iam.federation_write"
  | "iam.federation_remove"
  | "iam.account_write"
  | "sts.credential_mint"
  | "secret.write"
  | "secret.policy_write"
  | "parameter.write"
  | "ssm.policy_write"
  | "ssm.node_write"
  | "ssm.credential_mint"
  | "ssm.session"
  | "ssm.run"
  | "ssm.snapshot_url"
  | "s3.session"
  | "bucket.policy_write"
  | "bucket.acl_write"
  | "bucket.public_access_write"
  | "bucket.export_write"
  | "bucket.lifecycle_write"
  | "object.put"
  | "object.delete"
  | "ec2.data_read"
  | "ec2.instance_write"
  | "ec2.network_write"
  | "ec2.storage_write"
  | "ec2.key_pair_write"
  | "ec2.key_pair_mint"
  | "ec2.tag_write"
  | "ec2.policy_write"
  | "write.other"

/** The target kinds a rule condition can name (§6, "Conditions"). */
export const awsConditionKeys = [
  "role",
  "user",
  "group",
  "policy",
  "bucket",
  "key",
  "secret",
  "parameter",
  "model",
  "job",
  "guardrail",
  "document",
  "instance",
] as const satisfies ReadonlyArray<AwsTargetKind>
export type AwsConditionKey = (typeof awsConditionKeys)[number]

/** The AWS gate's action metadata: the generic `ActionMeta` over its condition keys. */
export type AwsActionMeta = ActionMeta<AwsConditionKey>

const min15_10: GrantLimit = { minutes: 15, uses: 10 }
const hour20: GrantLimit = { minutes: 60, uses: 20 }
const hour50: GrantLimit = { minutes: 60, uses: 50 }
const hour2000: GrantLimit = { minutes: 60, uses: 2_000 }
const hours4_10k: GrantLimit = { minutes: 240, uses: 10_000 }
const hours8_50k: GrantLimit = { minutes: 480, uses: 50_000 }

/** Explicit per-width grant caps for `bedrock.invoke` (all <= base `hours8_50k`, strictly tighter when widened). */
export const bedrockInvokeWidthCaps = {
  exact: hours8_50k,
  exactAnyOp: hours8_50k,
  baseModel: hours8_50k,
  exactAnyRegion: hours4_10k,
  baseModelAnyRegion: hours4_10k,
  anyModel: hours4_10k,
  anyModelAnyRegion: hour2000,
} as const satisfies Readonly<Record<string, GrantLimit>>

/** Explicit per-width grant caps for `bedrock.async_invoke` (all <= base `hour20`, strictly tighter when widened). */
export const bedrockAsyncInvokeWidthCaps = {
  exact: hour20,
  keyPrefix: hour20,
  baseModel: hour20,
  exactAnyRegion: min15_10,
  baseModelAnyRegion: min15_10,
  anyModel: min15_10,
  anyModelAnyRegion: min15_10,
} as const satisfies Readonly<Record<string, GrantLimit>>

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none"): AwsActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions: awsConditionKeys,
})
const allow = (description: string, grantCap: GrantCap, capReason?: string): AwsActionMeta => ({
  ...meta(description, "allow", grantCap),
  ...(capReason === undefined ? {} : { capReason }),
})
const ask = (description: string, grantCap: GrantCap = "none", capReason?: string): AwsActionMeta => ({
  ...meta(description, "ask", grantCap),
  ...(capReason === undefined ? {} : { capReason }),
})
const deny = (description: string): AwsActionMeta => meta(description, "deny")
const locked = (description: string): AwsActionMeta => ({ ...meta(description, "deny"), locked: true })
const loophole = (m: AwsActionMeta, risk: string, narrower: string): AwsActionMeta => ({ ...m, loophole: { risk, narrower } })

const nodeRisk = "The command runs on the node and can read the node role's credentials from instance metadata, which then work without scro."
const valueRisk = "The value may be a credential, which then works without scro."
const resourcePolicyRisk =
  "A document or permission that names * or another account gives access to principals outside the credential's account, whose calls never pass scro."
const resourcePolicyNarrower = "Name the exact accounts and actions, or share through a role in the person's account."

/**
 * The action table (§2), with the grant caps (§6, "Grants") and the loophole
 * warnings (§6, "Loophole warnings"). A warning that depends on the request,
 * such as a resource policy naming `*`, sits on the action all the same: a
 * rule that allows the action allows that request too.
 */
export const awsActions: Readonly<Record<AwsActionName, AwsActionMeta>> = {
  read: allow(
    "List, describe or get metadata: every List or Read operation no other row names",
    hour50,
    "Metadata reads do not change state, so grants stay capped at 1 h and 50 uses.",
  ),
  "object.read": ask(
    "Read an S3 object: GetObject, a copy source, an object a Bedrock call reads",
    hour20,
    "Reading S3 objects exposes stored data outside scro, so grants stay capped at 1 h and 20 uses.",
  ),
  "secret.read": loophole(
    ask(
      "Read a Secrets Manager secret value",
      hour20,
      "Secret values can work outside scro, so grants stay capped at 1 h and 20 uses.",
    ),
    valueRisk,
    "Scope the rule to named secrets that hold no credential, and store a credential in the vault, so the agent uses it through scro.",
  ),
  "parameter.read": loophole(
    ask(
      "Read an SSM parameter value",
      hour20,
      "Parameter values can hold credentials usable outside scro, so grants stay capped at 1 h and 20 uses.",
    ),
    valueRisk,
    "Scope the rule to named parameters that hold no credential, and store a credential in the vault, so the agent uses it through scro.",
  ),
  "ssm.data_read": ask("Read SSM command output, a document, or the parameters a command or task runs with"),
  "bedrock.invoke": {
    ...allow(
      "Run inference on a Bedrock model",
      hours8_50k,
      "Synchronous Bedrock inference runs per request without modifying resources, so grants stay capped at 8 h and 50,000 uses (tighter when widened across models or regions).",
    ),
    widthCaps: bedrockInvokeWidthCaps,
  },
  "bedrock.async_invoke": {
    ...ask(
      "Start an asynchronous Bedrock invocation that writes to an S3 URI",
      hour20,
      "Async Bedrock invocations incur spend and write output to S3, so grants stay capped at 1 h and 20 uses (tighter when widened across models or regions).",
    ),
    widthCaps: bedrockAsyncInvokeWidthCaps,
  },
  "bedrock.job_create": ask("Create a Bedrock customization, invocation, import, copy or evaluation job"),
  "bedrock.spend_commit": ask("Commit spend or terms: provisioned throughput, a model agreement, a marketplace endpoint, or a trusted access program's enrollment or application"),
  "bedrock.logging_write": ask("Change where Bedrock logs or keeps prompts and responses: logging, a model provider's data retention storage, or a project's data retention"),
  "bedrock.guardrail_write": ask("Create, change or delete a Bedrock guardrail"),
  "iam.pass_role": ask("Pass an IAM role to an AWS service to assume"),
  "iam.principal_write": ask("Create, update or delete an IAM user, role, group or instance profile"),
  "iam.policy_create": ask("Create an IAM managed policy"),
  // Locked instead when the removed document holds a `Deny` or cannot be read (§2).
  "iam.policy_revoke": ask("Detach or delete an IAM policy or policy version"),
  "iam.policy_grant": locked("Attach or put an IAM policy, change a trust policy, boundary, group or principal tags"),
  "iam.credential_write": locked("Create or change an IAM access key, password, SSH key, certificate or MFA device"),
  // The deletes and deactivations of `iam.credential_write`, which hand out nothing (C34).
  "iam.credential_remove": ask("Delete or deactivate an IAM credential"),
  "iam.federation_write": locked("Create or change an OIDC or SAML provider, or a delegation request"),
  // The provider deletes and client id removals of `iam.federation_write` (C34).
  "iam.federation_remove": ask("Delete an OIDC or SAML provider, or remove a client id"),
  "iam.account_write": deny("Change account settings: password policy, alias, STS preferences, server certificates"),
  "sts.credential_mint": locked("Get temporary credentials from STS"),
  "secret.write": ask("Create, change, rotate, replicate or delete a Secrets Manager secret"),
  "secret.policy_write": loophole(
    ask("Put or delete a Secrets Manager resource policy, or replicate a secret to or from another account"),
    resourcePolicyRisk,
    resourcePolicyNarrower,
  ),
  "parameter.write": ask("Put, label or delete an SSM parameter"),
  "ssm.policy_write": loophole(
    ask("Put or delete an SSM resource policy, or share a document"),
    resourcePolicyRisk,
    resourcePolicyNarrower,
  ),
  "ssm.node_write": loophole(
    ask("Change what an SSM document runs, a maintenance window's targets or an SSM service setting"),
    "It changes what a document runs or which role SSM uses, so it widens every rule that allows ssm.run by that document.",
    "Keep it ask for the documents a run rule names.",
  ),
  "ssm.credential_mint": locked("Get SSM access tokens or a managed instance activation code"),
  "ssm.session": loophole(
    deny("Start or resume an SSM session: a shell on a managed node"),
    "A shell on the node, with the same reach to the node role's credentials, and its commands never pass the gate.",
    "Scope the rule to named instances and a session document that runs a fixed command, or use ssm.run with a named document.",
  ),
  "ssm.run": loophole(
    deny("Run code on managed nodes: commands, automations, associations, maintenance window tasks"),
    nodeRisk,
    "Scope the rule to named documents and instances. Never name AWS-RunShellScript or AWS-RunPowerShellScript, whose parameters are any command. Or run on nodes whose role grants only what the agent may do.",
  ),
  "ssm.snapshot_url": loophole(
    deny("Get a presigned patch snapshot link for an instance"),
    "The answer is a presigned link that works without the proxy.",
    "Scope the rule to named instances.",
  ),
  "s3.session": locked("Create an S3 Express session, which returns credentials"),
  "bucket.policy_write": loophole(ask("Put or delete an S3 bucket policy"), resourcePolicyRisk, resourcePolicyNarrower),
  "bucket.acl_write": loophole(
    ask("Change an S3 bucket or object ACL, or the bucket's ownership controls"),
    "A grant to AllUsers, AuthenticatedUsers or another account gives access to the whole bucket for principals whose calls never pass scro.",
    "Keep the public access block on, and share by a bucket policy that names exact accounts.",
  ),
  "bucket.public_access_write": loophole(
    ask("Put or delete an S3 bucket's public access block"),
    "A public access block flag turned off lets a policy or ACL open the whole bucket to principals whose calls never pass scro.",
    "Keep the public access block on, and share by a bucket policy that names exact accounts.",
  ),
  "bucket.export_write": ask("Copy, list, log or announce a bucket's objects to a destination"),
  "bucket.lifecycle_write": ask("Put lifecycle rules, which can expire a bucket's objects"),
  "object.put": ask(
    "Put, copy or upload an S3 object, which replaces any object at its key",
    hour50,
    "S3 writes can overwrite existing objects, so grants stay capped at 1 h and 50 uses.",
  ),
  "object.delete": ask(
    "Delete an S3 object, or set its retention or legal hold",
    hour20,
    "Deleting S3 objects or changing retention can lose data, so grants stay capped at 1 h and 20 uses.",
  ),
  "ec2.data_read": loophole(
    ask(
      "Read EC2 data whose output can hold secrets: instance passwords, user data, VPN keys, client configs, console output or presigned URLs",
      hour20,
      "EC2 data can hold credentials usable outside scro, so grants stay capped at 1 h and 20 uses.",
    ),
    valueRisk,
    "Avoid storing secrets in user data or instance consoles, and scope the rule only to specific non-sensitive operations or instances.",
  ),
  "ec2.instance_write": ask(
    "Launch, start, stop, reboot, terminate or modify EC2 instances, fleets or launch templates",
    min15_10,
    "Each repeat can launch or stop paid instances, so grants stay capped at 15 min and 10 uses.",
  ),
  "ec2.network_write": loophole(
    ask(
      "Create, change or delete EC2 security groups, rules, VPCs, subnets, route tables, interfaces or Elastic IPs",
      min15_10,
      "Network changes decide what can reach an instance, so grants stay capped at 15 min and 10 uses.",
    ),
    "Opening ingress to 0.0.0.0/0 or ::/0 exposes instances directly to the internet, outside scro.",
    "Restrict ingress CIDRs to specific private subnets or allowlisted addresses instead of 0.0.0.0/0 or ::/0.",
  ),
  "ec2.storage_write": ask(
    "Create, attach, detach, copy, modify, register or delete EC2 volumes, snapshots or AMIs",
    min15_10,
    "Storage changes can lose data or add cost, so grants stay capped at 15 min and 10 uses.",
  ),
  "ec2.key_pair_write": ask("Import a public SSH key pair or delete an EC2 key pair"),
  "ec2.key_pair_mint": loophole(
    deny("Create an EC2 key pair, which returns an SSH private key"),
    "The response carries a private SSH key that grants access to instances outside scro.",
    "Generate a key pair locally and call ImportKeyPair with the public key, or use SSM Session Manager.",
  ),
  "ec2.tag_write": ask(
    "Create or delete tags on EC2 resources",
    hour20,
    "IAM policies can depend on tags, so grants stay capped at 1 h and 20 uses.",
  ),
  "ec2.policy_write": loophole(
    ask("Change EC2 sharing, launch permissions, network interface permissions or public access block settings for AMIs or snapshots"),
    resourcePolicyRisk,
    "Keep AMI and snapshot block public access enabled, and share only with exact AWS account IDs.",
  ),
  "write.other": ask("Any other write the service models name, keyed by its operation"),
}

/** Every action the AWS classifier can emit, in table order. */
export const awsActionNames: ReadonlyArray<AwsActionName> = Object.keys(awsActions).filter(
  (name): name is AwsActionName => Object.hasOwn(awsActions, name),
)

/**
 * Actions an agent's proposal cannot make `allow` (§6, "High-impact"; spar §3
 * G17): only the person writes such a rule. Every `deny` row counts too
 * (`isAwsHighImpact`), so a proposal cannot open `ssm.run` either.
 */
export const awsHighImpactActions: ReadonlyArray<AwsActionName> = [
  "iam.pass_role",
  "iam.principal_write",
  "iam.policy_create",
  "iam.policy_revoke",
  "iam.credential_remove",
  "iam.federation_remove",
  "object.read",
  "secret.read",
  "parameter.read",
  "ssm.data_read",
  "bedrock.job_create",
  "bedrock.spend_commit",
  "bedrock.logging_write",
  "secret.policy_write",
  "ssm.policy_write",
  "bucket.policy_write",
  "bucket.acl_write",
  "bucket.public_access_write",
  "ssm.node_write",
  "bucket.export_write",
  "bucket.lifecycle_write",
  "secret.write",
  "parameter.write",
  "ec2.data_read",
  "ec2.instance_write",
  "ec2.network_write",
  "ec2.storage_write",
  "ec2.key_pair_write",
  "ec2.tag_write",
  "ec2.policy_write",
  "write.other",
]

/** Whether an agent's proposal may not make `action` `allow`: a high-impact action, a `deny` row or a locked one. */
export const isAwsHighImpact = (action: AwsActionName): boolean =>
  awsActions[action].defaultMode === "deny" || awsHighImpactActions.includes(action)

/** The EC2 actions a grant may cover, only for a request whose settings the classifier could pin (`AwsActionFacts.settings`; C-aws-ec2-grant-settings). */
export const ec2GrantActions: ReadonlyArray<AwsActionName> = [
  "ec2.data_read",
  "ec2.instance_write",
  "ec2.network_write",
  "ec2.storage_write",
  "ec2.tag_write",
]

/** The policy rows, where every permission-management operation lands (§2). */
export const policyRows: ReadonlyArray<AwsActionName> = [
  "iam.policy_grant",
  "iam.policy_create",
  "iam.policy_revoke",
  "iam.account_write",
  "secret.policy_write",
  "ssm.policy_write",
  "bucket.policy_write",
  "bucket.acl_write",
  "bucket.public_access_write",
  "ec2.policy_write",
]

/**
 * The rows whose operations the proxy process never fetches (§3, "Secret
 * members"; `proxy/docs/design/aws-proxy.md` §9): the data reads and the
 * reads that mint.
 */
export const neverFetchRows: ReadonlyArray<AwsActionName> = [
  "secret.read",
  "parameter.read",
  "ssm.data_read",
  "sts.credential_mint",
  "ssm.credential_mint",
  "ssm.snapshot_url",
  "ec2.data_read",
  "ec2.key_pair_mint",
]
