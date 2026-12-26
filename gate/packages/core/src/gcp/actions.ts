/**
 * The Google Cloud gate's action table (`docs/design/google-cloud.md` §4.3,
 * with the design review of 2026-11-28): each action's default mode, grant
 * cap, loophole warning and whether it is locked. Which methods land in
 * which action is `method-actions.ts`.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export const gcpActionNames = [
  "read",
  "vertex.invoke",
  "vertex.data_read",
  "vertex.cache_write",
  "vertex.job_create",
  "vertex.spend_commit",
  "vertex.token_mint",
  "speech.recognize",
  "speech.write",
  "resource.policy_write",
  "object.read",
  "object.write",
  "object.delete",
  "bucket.write",
  "bucket.policy_write",
  "bucket.export_write",
  "storage.hmac_key_write",
  "iam.credential_write",
  "iam.credential_read",
  "iam.credential_remove",
  "iam.policy_grant",
  "iam.role_create",
  "iam.role_delete",
  "iam.principal_write",
  "iam.act_as",
  "iam.federation_write",
  "iam.federation_remove",
  "project.write",
  "project.org_policy_write",
  "project.delete",
  "write.other",
] as const
export type GcpActionName = (typeof gcpActionNames)[number]

/** The target kinds a rule condition can name. */
export const gcpConditionKeys = ["model", "endpoint", "bucket", "serviceAccount"] as const
export type GcpConditionKey = (typeof gcpConditionKeys)[number]

export type GcpActionMeta = ActionMeta<GcpConditionKey>

const hour20: GrantLimit = { minutes: 60, uses: 20 }
const hour2000: GrantLimit = { minutes: 60, uses: 2_000 }
const hours4_10k: GrantLimit = { minutes: 240, uses: 10_000 }
const hours8_50k: GrantLimit = { minutes: 480, uses: 50_000 }

/** Explicit per-width grant caps for `vertex.invoke` (all <= base `hours8_50k`, strictly tighter when widened). */
export const vertexInvokeWidthCaps = {
  exact: hours8_50k,
  exactAnyOp: hours8_50k,
  exactAnyLocation: hours4_10k,
  anyModel: hours4_10k,
  anyModelAnyLocation: hour2000,
} as const satisfies Readonly<Record<string, GrantLimit>>

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none"): GcpActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions: gcpConditionKeys,
})
const allow = (description: string, grantCap: GrantCap, capReason?: string): GcpActionMeta => ({
  ...meta(description, "allow", grantCap),
  ...(capReason === undefined ? {} : { capReason }),
})
const ask = (description: string, grantCap: GrantCap = "none", capReason?: string): GcpActionMeta => ({
  ...meta(description, "ask", grantCap),
  ...(capReason === undefined ? {} : { capReason }),
})
const deny = (description: string): GcpActionMeta => meta(description, "deny")
const locked = (description: string): GcpActionMeta => ({ ...meta(description, "deny"), locked: true })
const loophole = (m: GcpActionMeta, risk: string, narrower: string): GcpActionMeta => ({ ...m, loophole: { risk, narrower } })

const publicRisk = "A binding or ACL that names allUsers or allAuthenticatedUsers gives anyone access, and their reads never pass scro."

export const gcpActions: Readonly<Record<GcpActionName, GcpActionMeta>> = {
  read: allow(
    "List or get metadata: every read method no other row names",
    hour20,
    "Metadata reads do not change state, so grants stay capped at 1 h and 20 uses.",
  ),
  "vertex.invoke": {
    ...allow(
      "Run inference on a Vertex AI model or endpoint",
      hours8_50k,
      "Vertex AI inference runs per request without modifying resources, so grants stay capped at 8 h and 50,000 uses (tighter when widened across models or locations).",
    ),
    widthCaps: vertexInvokeWidthCaps,
  },
  "vertex.data_read": ask(
    "Read the data a Vertex AI store holds: a RAG corpus or Vertex AI Search data store a model call retrieves from, memories, examples, feature values or index datapoints",
    hour20,
    "Reading stored AI data exposes private corpus contents outside scro, so grants stay capped at 1 h and 20 uses.",
  ),
  "vertex.cache_write": ask(
    "Create, change or delete a Vertex AI context cache, which can hold gs:// content",
    hour20,
    "Context caches can hold private bucket data and incur storage cost, so grants stay capped at 1 h and 20 uses.",
  ),
  "vertex.job_create": loophole(
    ask("Create a Vertex AI job that runs on Google's compute and reads or writes buckets"),
    "A job runs code on Google's compute as its service account, and that code can read the account's token, which then works without scro.",
    "Scope the rule to a project and a job service account that holds only the roles the job needs.",
  ),
  "vertex.spend_commit": ask("Keep paid compute running: deploy a model or index, or create a resource pool"),
  "vertex.token_mint": locked("Mint an access token for a Vertex AI feature view or notebook"),
  "speech.recognize": allow(
    "Run speech recognition on a Cloud Speech-to-Text recognizer",
    hours8_50k,
    "Speech-to-Text recognition runs per request without modifying resources, so grants stay capped at 8 h and 50,000 uses.",
  ),
  "speech.write": ask("Create, change, delete or undelete a Speech-to-Text recognizer, custom class, phrase set or location config"),
  "resource.policy_write": loophole(
    ask("Change the IAM policy of a Vertex AI resource"),
    publicRisk,
    "Name the exact principals, and keep allUsers and allAuthenticatedUsers out of the policy.",
  ),
  "object.read": ask(
    "Read an object's data: a Storage download, a copy source, a gs:// URI a Vertex AI call reads",
    hour20,
    "Downloading objects exposes stored data outside scro, so grants stay capped at 1 h and 20 uses.",
  ),
  "object.write": loophole(
    ask(
      "Write an object: an upload, a copy destination, a gs:// URI a Vertex AI call writes",
      hour20,
      "Object writes can overwrite data or create resumable upload URIs usable outside scro, so grants stay capped at 1 h and 20 uses.",
    ),
    "A resumable upload's session URI lets anyone who holds it upload to that object for a week, without scro.",
    "Scope the rule to the bucket and object prefix the agent writes to.",
  ),
  "object.delete": ask("Delete objects"),
  "bucket.write": ask("Create, change, relocate or delete a bucket"),
  "bucket.policy_write": loophole(
    ask("Change who can reach a bucket or object: its IAM policy or an ACL"),
    publicRisk,
    "Name the exact principals, and keep allUsers and allAuthenticatedUsers out of the policy and the ACLs.",
  ),
  "bucket.export_write": ask("Send a bucket's events or logs elsewhere: a Pub/Sub notification or a log bucket"),
  "storage.hmac_key_write": locked("Create or activate a Storage HMAC key"),
  "iam.credential_write": locked("Create, upload or enable a service account key, sign as a service account, or create an OAuth client secret or SCIM token"),
  "iam.credential_read": loophole(
    ask("Read an OAuth client credential, which carries its client secret"),
    "The client secret works without scro.",
    "Keep the agent off OAuth client credentials; read their metadata through list calls of the OAuth client.",
  ),
  "iam.credential_remove": ask("Delete or disable a service account key"),
  "iam.policy_grant": locked("Change the IAM policy of a project, folder, organization, service account, pool or tag, or widen a custom role"),
  "iam.role_create": ask("Create a custom IAM role"),
  "iam.role_delete": ask("Delete a custom IAM role"),
  "iam.principal_write": loophole(
    ask("Create, change, disable, enable, undelete or delete a service account"),
    "Enabling or undeleting a service account revives its existing keys, which work without scro.",
    "Scope the rule to create, change and delete on named service accounts; ask for enable and undelete.",
  ),
  "iam.act_as": ask("Run a Vertex AI resource as a service account the request names"),
  "iam.federation_write": locked("Create or change a workload or workforce identity pool, provider, key, OAuth client or SCIM tenant"),
  "iam.federation_remove": ask("Delete an identity pool, provider, key or OAuth client, or revoke a subject's sessions"),
  "project.write": ask("Create, change, move or undelete a project or folder, or change its tags or liens"),
  "project.org_policy_write": loophole(
    deny("Set or clear an organization policy on a project, folder or organization"),
    "Clearing a constraint can lift what keeps service account keys from being created or data from being shared outside the domain.",
    "Allow it only on a named project, for the person to sign.",
  ),
  "project.delete": loophole(
    deny("Delete a project or folder"),
    "Every resource in the project stops at once, though Google keeps the project for 30 days.",
    "Delete the resources one by one, or allow it only on a named sandbox project.",
  ),
  "write.other": ask("Any other write method of the vendored documents"),
}
