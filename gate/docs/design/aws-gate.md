# The AWS gate: the gate process half of phase 5

**Status: built: every step of section 10, 5b and its joint e2e, 5c. The
live smoke against real AWS is still to run (P§14).** Phase 5 of `scro.md`
§14, gate side. The proxy half is `proxy/docs/design/aws-proxy.md` (cited as P§), the proxy PM's;
section 9 says what the gate takes from it. Revised for spar's joint review,
`docs/reviews/spar-11-aws.md` (cited as spar §), and for the product owner's
answers, `DECISIONS.md` C31: both are written in place as this doc's
position. Section 11 keeps the product question, now answered, and the
questions for the PMs. Locks follow `gate/AGENTS.md` "Locking an action".
Terms are in `../../../GLOSSARY.md`.

"Verified" means one of: read in botocore 1.43.123 (`uv pip install
botocore==1.43.123`, the version `scro.md` §5 read), run against it this
session with a stubbed `before-send` handler that never reaches AWS, read in
AWS's service reference fetched 2026-11-01, or read on the linked AWS page.
"Verified in spar-11" means spar ran or read it (spar's header). "Verified at
1.42.63" means read in that botocore, not the pin. Paths starting `botocore/`
are in that package. "Inference" marks the rest.

## Summary

1. **One gate, `aws`, and one preset, `aws`,** for IAM, STS, Bedrock control
   plane and runtime, Secrets Manager, SSM, EC2, Service Quotas and S3, as a gate module beside
   GitHub's (`GateModule`, `gate/packages/core/src/gate-module.ts`; registry
   `gate/apps/web/src/server/gates.ts`). C11 lets a credential carry one gate,
   and one key pair spans every service (spar §3 G1, G2).
2. **The classifier reads the service models.** botocore's `service-2.json`
   per service, pinned to one botocore version, plus AWS's service reference
   for access levels, permission management and `iam:PassRole`. A script trims
   both into one generated file; a test fails on any operation nobody
   decided.
3. **Strict readers.** Every name once, in its exact case, a member of the
   operation's input shape, under the protocol's content type; anything else
   is `Unclassified` (section 3, "Parser spec").
4. **Defaults** follow `scro.md` §4 and §13: list and describe reads
   `allow`, data reads `ask`, writes `ask`, credential minting and identity
   policy grants locked, anything the models do not name `deny`. Rules scope
   by the resource's account, not only the credential's. Running code on
   nodes is `deny`, not locked: a signed rule may allow it, and the policy
   page shows its loophole warning (section 6).
5. **An AWS ask does not hold.** It answers at once with an ask refusal in the
   protocol's error shape, status 403, which botocore neither retries nor
   reads as throttling in any retry mode (verified, section 5).
6. **The fingerprint leaves out idempotency tokens** and never sees the
   per-attempt SDK headers, so the agent's retry rides its approval. A retry
   that joins moves the approval to its own request record (C21), and
   `approval.finish` verifies against the intent text that `approval.begin`
   served (section 7).
7. **The vault page needs no new code.** The AWS module's presenter points
   into the signed intent; the page's one renderer draws it (C15).

## 1. Scope and hosts

| Service | Service model (`signing.service_model`) | Signing name | Protocol (`metadata.protocols`) | Operations | Host (P§3) |
|---|---|---|---|---|---|
| IAM | `iam` | `iam` | `query` | 181 | `iam.amazonaws.com` (`globalEndpoint`) |
| STS | `sts` | `sts` | `query` | 12 | `sts.amazonaws.com`, `sts.{r}.amazonaws.com` |
| Bedrock control plane | `bedrock` | `bedrock` | `rest-json` | 133 | `bedrock.{r}.amazonaws.com` |
| Bedrock runtime | `bedrock-runtime` | `bedrock` | `rest-json` | 11 | `bedrock-runtime.{r}.amazonaws.com` |
| Secrets Manager | `secretsmanager` | `secretsmanager` | `json` 1.1, target prefix `secretsmanager` | 26 | `secretsmanager.{r}.amazonaws.com` |
| SSM | `ssm` | `ssm` | `json` 1.1, target prefix `AmazonSSM` | 154 | `ssm.{r}.amazonaws.com` |
| EC2 | `ec2` | `ec2` | `ec2` (`2016-11-15`) | 861 | `ec2.{r}.amazonaws.com` |
| Service Quotas | `servicequotas` | `servicequotas` | `json` 1.1, target prefix `ServiceQuotasV20190624` | 26 | `servicequotas.{r}.amazonaws.com` |
| S3 | `s3` | `s3` | `rest-xml` | 119, less the directory-bucket and alias operations (section 3) | `s3.amazonaws.com`, `s3.{r}.amazonaws.com`, `{bucket}.s3[.{r}].amazonaws.com` |

Names, protocols and counts verified at botocore `1.44.15` in
`gate/packages/core/src/aws/models.gen.ts` (`service-2.json` `metadata`); so
are the IAM and STS `globalEndpoint`s. The host forms are the proxy's sigv4 host
table (P§3). Each service lists exactly one protocol. botocore picks the first
protocol it supports from `protocols` (`botocore/model.py`
`ServiceModel.resolved_protocol`, order in `botocore/utils.py`
`PRIORITY_ORDERED_SUPPORTED_PROTOCOLS`). None of the nine uses JSON 1.0. The
classifier still reads both JSON versions, since both send the operation in
`X-Amz-Target` (`botocore/serialize.py` `JSONSerializer.serialize_to_request`).

- **Every operation of a host is classified**, not only the ones the phase
  names. The SSM host serves `SendCommand` and `StartSession` beside Parameter
  Store; the S3 host serves object reads beside bucket policy writes.
- **The runtime is in the gate.** `bedrock.invoke` reads S3 (section 3,
  "Bedrock inference and S3"), so a gateless runtime credential would make
  those reads, and `StartAsyncInvoke`, unasked (spar §3 G2). This supersedes
  proxy D144 for Bedrock (C76). The cost is one gate round trip per inference call. Measured in
  5c (C82) at the gate's `/v1/authorize` on loopback, for a captured
  `Converse`, 25 calls after 5 warm-up calls, on a 2-vCPU machine over six
  runs: median 2.8 to 7.2 ms, p95 5.0 to 23.9 ms. A boto3 `Converse` through
  the whole chain, proxy process, gate process and fake AWS, took a median
  of 46 to 56 ms.
- **Out of scope:** `bedrock-agent` and `bedrock-agent-runtime`, S3 Control
  (`{account}.s3-control.{r}.amazonaws.com`, account-level public access
  block), S3 Express directory buckets, China and GovCloud partitions. Their
  hosts stay out of the sigv4 host table, so a request there gets a blind
  tunnel and fails at AWS (`scro.md` §5).
- A credential carries the gate `aws` from the preset `aws` (C4). Its secret,
  record and placeholder key pair are P§6.

## 2. Action table

Action names follow the glossary's `noun.verb` style. `operation` carries the
SDK operation name, as `write.other` does for GitHub
(`gate/packages/core/src/github/classified-action.ts`). Targets are the names
and ARNs the request carries; the classifier builds no ARN it cannot see,
since an IAM ARN holds a path the request may not name. Each target carries
an account (section 3, "Targets, ARNs and accounts"). The rule scope is
account, region and resource ARN pattern (section 6).

| Action | Default | Operations | Targets |
|---|---|---|---|
| `read` | allow | Every operation whose service reference actions are all List or Read access level and that no row below names | the names it carries |
| `object.read` | ask | S3 `GetObject`, `GetPart`, `GetObjectTorrent`, `SelectObjectContent`, `GetObjectAnnotation` (its payload); the source of `CopyObject` and `UploadPartCopy`; each `s3Location` in a runtime call (section 3) | bucket, key, owner |
| `secret.read` | ask | `GetSecretValue`, `BatchGetSecretValue`; SSM `GetParameter` and `GetParameters` on `/aws/reference/secretsmanager/{secret}` (section 3) | secret; `*` for a filtered `BatchGetSecretValue` |
| `parameter.read` | ask | `GetParameter`, `GetParameters`, `GetParametersByPath`, `GetParameterHistory` | parameter |
| `ssm.data_read` | ask | `GetCommandInvocation`, `ListCommandInvocations` (command stdout and stderr), `GetDocument`; the reads that echo a secret input (C56): `ListCommands`, `DescribeAssociation`, `ListAssociationVersions` (`Parameters`), `GetMaintenanceWindowTask`, `DescribeMaintenanceWindowTasks`, `GetMaintenanceWindowExecutionTask`, `GetMaintenanceWindowExecutionTaskInvocation`, `DescribeMaintenanceWindowExecutionTaskInvocations` (`TaskParameters`, `TaskInvocationParameters`), `GetPatchBaseline` (a source's `Configuration`) | command, instance, document, window |
| `bedrock.invoke` | allow | runtime `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream`, `CountTokens`, `ApplyGuardrail` | model |
| `bedrock.async_invoke` | ask | `StartAsyncInvoke`, which writes to an S3 URI the caller names (`sigv4.md` open question 6) | model, bucket |
| `bedrock.job_create` | ask | `CreateModelCustomizationJob`, `CreateModelInvocationJob`, `CreateModelImportJob`, `CreateModelCopyJob`, `CreateEvaluationJob`, `CreateCustomModel`, `CreateAdvancedPromptOptimizationJob` | job, model, the bucket of each S3 URI it reads or writes (section 3) |
| `bedrock.spend_commit` | ask | `CreateProvisionedModelThroughput`, `UpdateProvisionedModelThroughput`, `CreateFoundationModelAgreement`, `PutUseCaseForModelAccess`, `CreateMarketplaceModelEndpoint`, `UpdateMarketplaceModelEndpoint`, `RegisterMarketplaceModelEndpoint`, `CreateCustomModelDeployment`; a trusted access program's enrollments and applications (`PutTrustedAccessProgram{Account,Organization,Project}Enrollment`, `StartTrustedAccessProgram{Account,Organization,Project}Application`) | model |
| `bedrock.logging_write` | ask | `PutModelInvocationLoggingConfiguration`, `DeleteModelInvocationLoggingConfiguration`: every prompt and response goes to a bucket or log group; `Put{Account,Organization,Project}DataRetentionStorage` and their deletes: where a model provider's retained prompts and responses are stored; beside `CreateProject` or `UpdateProject` carrying `dataRetention`, whose mode can share them with the model provider | bucket, log group |
| `bedrock.guardrail_write` | ask | `CreateGuardrail`, `UpdateGuardrail`, `DeleteGuardrail`, `CreateGuardrailVersion`, `PutEnforcedGuardrailConfiguration`, `DeleteEnforcedGuardrailConfiguration` | guardrail |
| `iam.pass_role` | ask | Beside each operation that passes a role (section 3, "Passed roles") | role |
| `iam.principal_write` | ask | `CreateUser` and `CreateRole` without `Tags`, `CreateGroup`, `CreateInstanceProfile`, `CreateServiceLinkedRole`, `UpdateUser`, `UpdateRole`, `UpdateRoleDescription`, `UpdateGroup`, the matching deletes, `RemoveRoleFromInstanceProfile` | user, role, group |
| `iam.policy_create` | ask | `CreatePolicy`: a managed policy attached to nothing grants nothing | policy |
| `iam.policy_revoke` | ask | `Detach{User,Role,Group}Policy`, `Delete{User,Role,Group}Policy`, `DeletePolicy`, `DeletePolicyVersion`. Locked instead when the removed document holds a `Deny` statement or cannot be read, since removing a deny widens | principal, policy |
| `iam.policy_grant` | **locked** | `Attach{User,Role,Group}Policy`, `Put{User,Role,Group}Policy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `UpdateAssumeRolePolicy`, `Put/Delete{User,Role}PermissionsBoundary`, `AddUserToGroup`, `RemoveUserFromGroup` (it can drop a group's `Deny`), `AddRoleToInstanceProfile`, `AcquireRole`, `TagUser`, `UntagUser`, `TagRole`, `UntagRole`, and `CreateUser` or `CreateRole` carrying `Tags` (principal tags are ABAC grants at creation as by `TagUser`; `Tags` verified in spar-11) | principal, policy |
| `iam.credential_write` | **locked** | Access keys, login profiles and `ChangePassword`, service-specific credentials, SSH public keys, signing certificates, virtual and other MFA devices: every create, update, reset, enable and resync | user |
| `iam.credential_remove` | ask | The deletes and deactivations of the same credentials (C34): `DeleteAccessKey`, `DeleteLoginProfile`, `DeleteServiceSpecificCredential`, `DeleteSSHPublicKey`, `DeleteSigningCertificate`, `DeleteVirtualMFADevice`, `DeactivateMFADevice` | user |
| `iam.federation_write` | **locked** | OIDC and SAML provider writes, delegation requests (`CreateDelegationRequest`, `AcceptDelegationRequest`, `AssociateDelegationRequest`, `RejectDelegationRequest`, `UpdateDelegationRequest`, `SendDelegationToken`), `EnableOutboundWebIdentityFederation`, `DisableOutboundWebIdentityFederation` | provider |
| `iam.federation_remove` | ask | The provider deletes and client id removals (C34): `DeleteOpenIDConnectProvider`, `DeleteSAMLProvider`, `RemoveClientIDFromOpenIDConnectProvider` | provider |
| `iam.account_write` | deny | Account password policy, account alias, `SetSecurityTokenServicePreferences`, `PutAccountProperties`, the `Organizations` root credential and session switches, server certificates (`UploadServerCertificate` carries a private key) | account |
| `sts.credential_mint` | **locked** | `AssumeRole`, `AssumeRoleWithSAML`, `AssumeRoleWithWebIdentity`, `AssumeRoot`, `GetSessionToken`, `GetFederationToken`, `GetDelegatedAccessToken`, `GetWebIdentityToken`, `GetScopedCredentials` | role |
| `secret.write` | ask | `CreateSecret`, `PutSecretValue`, `UpdateSecret`, `DeleteSecret`, `RestoreSecret`, `RotateSecret`, `CancelRotateSecret`, `UpdateSecretVersionStage`, `ReplicateSecretToRegions`, `RemoveRegionsFromReplication`, `StopReplicationToReplica`, `DisassociateCrossAccountReplica` | secret |
| `secret.policy_write` | ask | Secrets Manager `PutResourcePolicy`, `DeleteResourcePolicy`, `AssociateCrossAccountReplica` (it replicates the secret into another account); beside a `CreateSecret` carrying `CrossAccountPrimaryARN`, whose replica gets a policy that lets the primary's account write it. A policy naming `*` or another account adds a finding and the loophole warning (C31) | secret |
| `parameter.write` | ask | `PutParameter`, `DeleteParameter`, `DeleteParameters`, `LabelParameterVersion`, `UnlabelParameterVersion` | parameter |
| `ssm.policy_write` | ask | SSM `PutResourcePolicy`, `DeleteResourcePolicy`, `ModifyDocumentPermission`: they share parameters or documents with other accounts, and `All` makes a document public (permission management in the service reference, verified in spar-11) | parameter, document |
| `ssm.node_write` | ask, loophole warning | `UpdateDocument`, `UpdateDocumentDefaultVersion`, `RegisterTargetWithMaintenanceWindow`, `UpdateMaintenanceWindowTarget`, `UpdateServiceSetting`, `RegisterDefaultHostManagementConfiguration`, `DeregisterDefaultHostManagementConfiguration`: each changes what runs on managed nodes or which role SSM uses | document, window, setting |
| `ssm.credential_mint` | **locked** | `GetAccessToken` (returns `Credentials`), `CreateActivation` (returns `ActivationCode`, which registers a machine with the `IamRole` it names; outputs verified) | instance, role |
| `ssm.session` | deny, loophole warning | `StartSession`, `ResumeSession` (return `TokenValue` and `StreamUrl`, verified): a shell on the node, which can read the node role's credentials | instance (`Target`), document (`DocumentName`); `ResumeSession` names only `SessionId`, so both are unknown |
| `ssm.run` | deny, loophole warning | `SendCommand`, `StartAutomationExecution`, `StartChangeRequestExecution`, `CreateAssociation`, `CreateAssociationBatch`, `UpdateAssociation`, `StartAssociationsOnce` ("Runs an association immediately", its model documentation, verified at 1.42.63), `RegisterTaskWithMaintenanceWindow`, `UpdateMaintenanceWindowTask`: each runs code on managed nodes, which can read the node role's credentials | document (`DocumentName`, `Name`), instance (`InstanceIds`, `InstanceId`), bucket (`OutputS3BucketName`); `Targets`, `TargetLocations` or `TargetLocationsURL` pick nodes the request does not name, so the instance is unknown (section 6, "Conditions"), as an association or window id leaves them (members verified) |
| `ssm.snapshot_url` | deny, loophole warning | `GetDeployablePatchSnapshotForInstance`: `SnapshotDownloadUrl` is a presigned link that works without the proxy | instance |
| `s3.session` | **locked** | `CreateSession`, which returns credentials. It serves directory buckets, whose hosts are outside the table, so the matcher never selects it (section 3); the row keeps it locked if such a host joins | bucket |
| `bucket.policy_write` | ask | `PutBucketPolicy`, `DeleteBucketPolicy`. A policy naming `*` or another account adds a finding and the loophole warning (C31) | bucket |
| `bucket.acl_write` | ask | `PutBucketAcl`, `PutObjectAcl`, `PutBucketOwnershipControls`, `DeleteBucketOwnershipControls`; also beside any S3 write that carries `x-amz-acl` or an `x-amz-grant-*` header | bucket, key |
| `bucket.public_access_write` | ask | `PutPublicAccessBlock`, `DeletePublicAccessBlock` | bucket |
| `bucket.export_write` | ask | `PutBucketReplication`, `PutBucketInventoryConfiguration`, `PutBucketLogging`, `PutBucketNotificationConfiguration`, `PutBucketAnalyticsConfiguration` (`StorageClassAnalysis.DataExport.Destination`, verified at 1.42.63): each copies, lists, logs or announces a bucket's objects to a destination the body names | bucket, destination |
| `bucket.lifecycle_write` | ask | `PutBucketLifecycleConfiguration`: expiry rules delete a bucket's objects | bucket |
| `object.put` | ask | `PutObject`, `CopyObject` (its destination), the multipart upload operations (`CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, `AbortMultipartUpload`), `RestoreObject`, object tagging, `RenameObject`'s destination. A put over an existing key replaces it (below) | bucket, key, owner |
| `object.delete` | ask | `DeleteObject`, `DeleteObjects` (each key), `RenameObject`'s source, `PutObjectRetention`, `PutObjectLegalHold`: retention and legal hold decide when an object can be deleted. Also beside a `PutObject`, `CopyObject` or `CreateMultipartUpload` that sets Object Lock (an `x-amz-object-lock-*` header), on the object it writes. A delete or retention change with `x-amz-bypass-governance-retention: true` carries the fact `bypassesGovernance` and its finding | bucket, key, owner |
| `ec2.data_read` | ask, loophole warning | EC2 reads whose output can hold secrets: `GetPasswordData`, `GetConsoleOutput`, `GetConsoleScreenshot`, `GetLaunchTemplateData`, `DescribeLaunchTemplateVersions`, `DescribeSpotFleetRequests`, `DescribeSpotInstanceRequests`, `DescribeVpnConnections`, `DescribeVerifiedAccessTrustProviders`, `ExportVerifiedAccessInstanceClientConfiguration`, `ExportClientVpnClientConfiguration`, `GetVpnConnectionDeviceSampleConfiguration`, `DescribeBundleTasks`, `DescribeConversionTasks`, `DescribeImportImageTasks`, `DescribeImportSnapshotTasks`, `GetInstanceUefiData` | instance |
| `ec2.instance_write` | ask | `RunInstances`, `StartInstances`, `StopInstances`, `RebootInstances`, `TerminateInstances`, `ModifyInstance*` (except `ModifyInstanceMetadataDefaults`, which maps to `write.other`), `AssociateIamInstanceProfile`, `DisassociateIamInstanceProfile`, `ReplaceIamInstanceProfileAssociation`, launch templates, fleets, spot requests and bundle tasks | instance |
| `ec2.network_write` | ask, loophole warning on public ingress | Security groups and rules (`CreateSecurityGroup`, `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules`, etc.), Elastic IPs (`AllocateAddress`, `AssociateAddress`, etc.), VPCs, subnets, routes, NAT/IGW, network interfaces, ACLs, flow logs, VPN and Verified Access trust providers | instance |
| `ec2.storage_write` | ask | Volumes (`CreateVolume`, `AttachVolume`, `DeleteVolume`, etc.), snapshots (`CreateSnapshot`, `CopySnapshot`, `DeleteSnapshot`, etc.), and AMIs (`RegisterImage`, `CopyImage`, `CreateImage`, `DeregisterImage`, VM import/export) | instance |
| `ec2.key_pair_write` | ask | `ImportKeyPair`, `DeleteKeyPair` | — |
| `ec2.key_pair_mint` | deny, loophole warning | `CreateKeyPair`: returns SSH private key `KeyMaterial` usable outside the proxy (not locked) | — |
| `ec2.tag_write` | ask | `CreateTags`, `DeleteTags` | — |
| `ec2.policy_write` | ask, loophole warning | EC2 `Permissions management` operations plus `ModifyImageAttribute` and `ResetImageAttribute` (sharing, launch permissions, network interface permissions, AMI/snapshot block public access) | — |
| `write.other` | ask | Any other operation in the vendored models that is not `read`, keyed by its operation | — |
| *(not in the table)* | **deny** | An operation, protocol or host the vendored models do not name; a request with query authentication (`X-Amz-Signature`, `scro.md` §5); a request the readers of section 3 refuse | — |

- **Credential-returning operations come from the models.** Each locked row
  that returns a credential was found by its output shapes' `sensitive`
  members (verified): IAM `CreateAccessKey`, `CreateServiceSpecificCredential`,
  `ResetServiceSpecificCredential`, `CreateVirtualMFADevice`; every STS
  operation but `GetCallerIdentity`, `GetAccessKeyInfo` and
  `DecodeAuthorizationMessage`; SSM `GetAccessToken`; S3 `CreateSession`. SSM
  `CreateActivation` returns a code whose shape is not marked `sensitive`
  (verified), so it is listed by hand.
- **What is locked, and what is not** (`gate/AGENTS.md` "Locking an
  action"). A row is locked only when its purpose is to hand out access that
  works without the proxy: minting a key or token (`sts.credential_mint`,
  `ssm.credential_mint`, `s3.session`), writing a credential
  (`iam.credential_write`, `iam.federation_write`), or granting a principal
  more permissions (`iam.policy_grant`, and `iam.policy_revoke` when it
  removes a `Deny`). `ssm.run` and `ssm.session` run code or a shell on a
  node, which can read the node role's credentials, but running commands is
  legitimate work, so they are `deny` with a loophole warning (C31). A
  session's `TokenValue` opens the session's own stream, not AWS access, so
  `ssm.session` sits apart from `ssm.credential_mint`.
- **S3 overwrites.** `PutObject`, `CopyObject` and `CompleteMultipartUpload`
  onto an existing key replace its object, and nothing in the request says
  whether one exists. The gate does not look it up: a `HeadObject` per put
  costs a round trip on every upload and can race a concurrent write
  (inference). So a put is `object.put` whether or not it overwrites, and a
  rule or grant that allows puts allows overwrites in its scope. The
  approval shows which: `If-None-Match: *` (a forwarded header, `seam.md`
  §1) makes S3 refuse the write when the key exists ("Uploads the object
  only if the object key name does not already exist", the S3 model's
  `IfNoneMatch` documentation, verified), and the intent says "creates only";
  without it, the finding "replaces any object at this key".
- **Permission management lands in a policy row, in every service.** The
  policy rows are `iam.policy_grant`, `iam.policy_create`, `iam.policy_revoke`,
  `iam.account_write`, `secret.policy_write`, `ssm.policy_write`,
  `bucket.policy_write`, `bucket.acl_write`, `bucket.public_access_write` and
  `ec2.policy_write`.
  `decisions.test.ts` fails on any operation whose service reference action is
  `IsPermissionManagement` and that sits in another row (spar §1 item 7).
- **Data reads** are the rows `object.read`, `secret.read`, `parameter.read`
  and `ssm.data_read` (`scro.md` §13 item 11). `GetParameterHistory` returns
  values (verified: `Parameters[].Value` is sensitive). The SSM reads that
  return a command's, association's or maintenance window task's parameters,
  or a patch source's configuration, return what the agent or a person sent
  as a secret member. Their model documentation calls these the values the
  task or command runs with and names no redaction (verified), so they are
  `ssm.data_read` (C56; spar §1 item 11). Secrets Manager
  `GetRandomPassword` returns a fresh value, not a stored one: `read`.
- **The 403 deny and the locked message** follow the GitHub module's
  `policyDenyMessage` (`gate/apps/web/src/server/github/answers.ts`), with the
  SDK operation and the service reference's IAM action names, e.g. `scro:
  denied sts.credential_mint (sts:AssumeRole on role ci): the action is
  locked and no policy can allow it`.

## 3. Classifier

Pure, as the GitHub classifier (`gate/packages/core/src/github/classify/`). It
reads the authorize call and the generated model table, returns
`ClassifiedCall` or `Unclassified`, and does no I/O except the lookups that
section 8 names, through the module's `lookups`.

### Steps

1. **Service and region** from the authorize call's `signing` (P§10, "§1
   Authorize call"): `{"service", "region", "service_model"}`, or `null` off
   AWS. The classifier picks the model by `service_model`, since the signing
   name `bedrock` serves two models. `signing` null, or a `service_model`
   with no vendored model, is `Unclassified`. The gate never parses the host
   for it.
2. **Query authentication** in the URL (`X-Amz-Signature`, `X-Amz-Credential`)
   is denied (`scro.md` §5). The proxy refuses it first (P§4).
3. **Operation, by protocol**, under the parser spec below:

   | Protocol | Operation from | Members from |
   |---|---|---|
   | `query` (IAM, STS) | `Action=` in the form body; `Version=` must equal the model's `apiVersion` | the form body, `Name.member.N` lists expanded (`botocore/serialize.py` `QuerySerializer`) |
   | `ec2` (EC2) | `Action=` in the form body; `Version=` must equal `2016-11-15` | the form body (`botocore/serialize.py` `EC2Serializer`: `queryName` override, capitalized `locationName`, 1-indexed list items without `.member.`, empty list scalar refused) |
   | `json` 1.0 and 1.1 | `x-amz-target`: `{targetPrefix}.{Operation}` | the JSON body |
   | `rest-json` (Bedrock) | method and path matched against each operation's `http.requestUri`, labels decoded | labels, query, `location: header` members, JSON body |
   | `rest-xml` (S3) | the S3 matcher below | labels, query, headers, XML body for the configuration writes and `DeleteObjects` |

4. **Targets** from the members the action table names, each with its account
   (below). A truncated body (`body_truncated`, past the gate's effective
   preview cap, `64 KiB` by default and configurable up to `4 MiB` via
   C-configurable-body-preview-cap):
   - `query`, `ec2`, `json`: `Unclassified`; their operation or targets sit in the
     body. The deny names the effective preview cap (default `64 KiB`), so a
     `PutSecretValue` near the 65 536-byte value quota is told why (spar §3 G13).
   - `rest-json`: `Unclassified`, since `roleArn` and `s3Location` sit in the
     body, but for the runtime calls of `bedrock.invoke`, which are `ask` with
     the finding "body not read" naming the effective preview cap (below).
   - S3 configuration writes and `DeleteObjects` (keys in
     `<Delete><Object><Key>`, verified in spar-11): `Unclassified`. S3 object
     writes classify from method, path, query and headers and do not need it
     (`scro.md` §5).
5. **Passed roles** (below) add `iam.pass_role`.
6. **ACL headers** on an S3 write add `bucket.acl_write`.
7. **Runtime S3 reads** (below) add `object.read`.

Captured from botocore 1.43.123 (verified), one per protocol:

```
POST https://iam.amazonaws.com/
content-type: application/x-www-form-urlencoded; charset=utf-8
Action=PutRolePolicy&Version=2010-05-08&RoleName=ci&PolicyName=p&PolicyDocument=%7B%22Version%22…

POST https://secretsmanager.us-east-1.amazonaws.com/
x-amz-target: secretsmanager.PutSecretValue
content-type: application/x-amz-json-1.1
{"SecretId": "prod/db", "SecretString": "…", "ClientRequestToken": "ea7801fa-…"}

POST https://bedrock.us-east-1.amazonaws.com/model-customization-jobs
{"jobName": "j", …, "roleArn": "arn:aws:iam::123456789012:role/r", …, "clientRequestToken": "360870e3-…"}

PUT https://my-bucket.s3.amazonaws.com/?policy
x-amz-checksum-crc32: o6a/Qw==
x-amz-sdk-checksum-algorithm: CRC32
```

The proxy refuses an `aws-chunked` body (P§5), and the setup line
`AWS_REQUEST_CHECKSUM_CALCULATION=when_required` makes botocore send
`PutObject` and `UploadPart` plain, with the body's SHA-256; `DeleteObjects`
sends its CRC32 in a header under either setting (verified in spar-11, §2 row
2). The classifier reads no object body.

### Parser spec

Gate step 3, "Protocol readers", builds from this section (spar §1 items 2, 3
and 4). How AWS's servers read a repeated or case-variant name is unknown
(inference), so the readers take one reading and refuse the rest: if the gate
kept the first `SecretId` and AWS the last, a rule `secret.read
secret=dev/*` would allow `prod/db`. The fetch side is already strict (P§9,
proxy D40).

Every reader:

- picks the single accepted non-CBOR wire protocol for the service model
  (`acceptedAwsProtocol`), ignoring `smithy-rpc-v2-cbor` / `rpc-v2-cbor` in
  `metadata.protocols` while failing closed if zero, more than one, or an
  unknown non-CBOR protocol remains; also requires `signing.service` to equal
  the model's `signingName`;
- validates every header key and value before protocol dispatch: keys must be
  lowercase HTTP tokens, values (except `user-agent`) printable ASCII without
  outer whitespace (`bad-header`); `smithy-protocol*`, `x-amzn-target`,
  `x-amzn-query-mode`, and undeclared `x-amzn-*` headers are refused
  (`unsupported-protocol`); undeclared `x-amz-*` headers (including bare
  `x-amz-meta-`) are refused (`unknown-member`); `accept` naming
  `application/cbor` or `+cbor` is refused on all AWS rows, and `content-type`
  naming CBOR is refused off S3 (`unsupported-protocol`). Media ranges are
  parsed strictly as RFC 9110 `1*tchar "/" 1*tchar` before optional parameters
  (rejecting spaces around `/`, comments, and malformed parameters); `accept`
  permits empty values and comma-separated lists (including empty list
  elements), while `content-type` off S3 must be a single non-empty media type
  (malformed `accept` and malformed, empty, or comma-separated `content-type`
  off S3 fail closed with `unsupported-protocol` and syntax-specific guidance);
- takes each name once, with the exact case of the model. A repeated form
  parameter, JSON key, XML element that is not a list member, query key or
  header is `Unclassified`; so is a case-folded duplicate or `action=` or
  `secretId`;
- takes only members of the operation's input shape, at their `location`,
  with `.member.N` lists expanded in order and no gap. A member the shape
  lacks is `Unclassified`, as is any declared header on a `query`, `ec2` or
  `json` call (except `x-amz-target` on `json`);
- requires the protocol's content type: `application/x-www-form-urlencoded`
  (with or without `; charset=utf-8`) for `query` and `ec2`,
  `application/x-amz-json-{jsonVersion}` for `json`, `application/json` (with
  or without `; charset=utf-8`) or none on `rest-json` even when the body is
  empty or truncated (unless `content-type` is a header member), and on S3
  non-streaming calls without a `content-type` header member, XML or none for
  XML/bodyless operations and JSON/plain/XML or none for `string` payloads
  (such as `PutBucketPolicy`). So no body is read by two parsers;
- reads `x-amz-target` only on `json` rows. On a `query`, `ec2`, `rest-json` or
  `rest-xml` call it is `Unclassified` (it is a declared header for the whole
  gate, P§10);
- never decodes `content-encoding`. The AWS module never gunzips, unlike the
  generic flow's `plainBody` (`gate/apps/web/src/server/authorize/flow.ts`).
  No operation in scope has a `requestcompression` trait (verified in
  spar-11). A `content-encoding` header on a call whose `service_model` is
  not `s3` is `Unclassified`; the proxy refuses it first (section 9). On S3
  `aws-chunked` is always refused, and a configuration or `DeleteObjects` body
  or operation without object metadata with one is `Unclassified`.

Per encoding:

- **Form bodies:** `&`-separated `name=value`, each half percent-decoded once,
  `+` decoded as a space (botocore sends `+`: `CreatePolicy` carried
  `%3A+%22`, verified in spar-11). A `%` not followed by two hex digits,
  invalid UTF-8 after decoding, a raw `;` (which a server might split a pair on
  and botocore percent-encodes, C69), a decoded control byte or space in a
  parameter name, a decoded NUL (`%00`) in a parameter value (`%0A`, `%0D` and
  `%09` stay allowed for policy documents and tags), or a case-folded duplicate
  parameter name is `Unclassified`. The query parser applies the same name/value
  byte checks and case-folded duplicate check.
- **JSON bodies:** one object, strict as proxy D40's decoder: no duplicate
  key, no trailing bytes, UTF-8 only. Nested structures follow the same
  member rule against their shapes; a `document` shape
  (`additionalModelRequestFields`, for example) is opaque and holds no target.
- **XML bodies:** the strict reader of section 8 (no DTD, comment, CDATA or
  processing instruction, the five predefined entities and no character
  reference, no raw carriage return, depth at most 32). The root and each
  element must be the shape's, by `locationName`; an `xmlns` must be the
  body's, and `xmlns:xsi` only where the shape has `xsi:` attribute members
  (`Grantee`). A body in a deprecated schema reads against the current shape:
  an element only the old shape has, such as the old notification's
  `InvocationRole`, is `Unclassified`. `SelectObjectContent` has no payload;
  its XML body is the input itself, rooted at the input's `locationName`.
- **Headers** are the forwarded and declared set the proxy filters (`seam.md`
  §1). A header member is read at its `locationName`. A declared header that
  names no member of the matched operation is `Unclassified` (C69; spar-12
  §4): the proxy signs it, and AWS may act on it while no fact or finding
  sees it, such as `x-amz-acl` on `UploadPart` or `x-amz-rename-source` on
  `PutObject` (inference). The exception is `x-amz-checksum-*` on an
  operation with a `ChecksumAlgorithm` member, since botocore adds
  `x-amz-checksum-crc32` beside `x-amz-sdk-checksum-algorithm` on the S3
  configuration writes (`PutBucketPolicy`, seven in the captures). A
  forwarded header that names no member is not read.
- **rest-json labels and query strings:** each path segment and query value
  percent-decoded once. A `%2F` inside a segment is a `/` in that label's
  value, and the label still matches one segment unless its template is
  greedy (`{Key+}`). So `Converse` by an application inference profile ARN
  (`/model/arn%3Aaws%3Abedrock%3A…%3Aapplication-inference-profile%2Fabc123/converse`,
  verified in spar-11) classifies with the ARN as model, and
  `/model/*/invoke-with-bidirectional-stream` still matches only its own
  route. The proxy lets `%2F` through inside one segment on rest-json rows
  only (P§4, amending proxy D16 there; spar §1 item 12). The readers decode a
  path as the proxy's allowlist and signer read it (C40): a `%2F` at a
  segment's edge, twice in a row or beside a `.` or `..` part, an empty or
  dot segment, an encoded `.`, `\` or `%`, and a raw `+` or `;` in a query
  are `Unclassified`.
  Each query key must be a `querystring` member of the matched operation.

### S3 operation matcher

Grouping S3's operations by method, path template and literal query keys,
with `x-id` ignored, gives 13 groups of two or more (verified in spar-11 §1
item 4). The dangerous direction is a key the gate routes on but S3 ignores:
`GET /b/k?uploadId=` or `GET /b/k?ACL` could read to the gate as `ListParts`
or `GetObjectAcl` and to S3 as `GetObject` (inference on S3's routing).

1. **Bucket and key:** the bucket from the host (virtual-hosted) or the first
   path segment (path style); the key is the rest of the path, decoded once.
   A bucket name with a suffix S3 reserves for access points and other
   bucket types (`-s3alias`, `--ol-s3`, `.mrap`, `--x-s3`, `--table-s3`;
   [bucket naming rules](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html))
   is `Unclassified`: it reaches an access point, which is out of scope. The
   proxy refuses these before the gate too (P§5); the gate does not rely on
   that. A path-style bucket must be a general purpose bucket name as S3
   issues them today, so a legacy upper-case name is `Unclassified`.
2. **The operation set** is the S3 model's, less the directory-bucket
   operations (`ListDirectoryBuckets`, `CreateSession`) and the operations
   with a `hostPrefix` (`WriteGetObjectResponse`), whose hosts are outside
   the table, and less the deprecated aliases. An alias collapses to
   its current operation: `GetBucketLifecycle` and `PutBucketLifecycle` to
   `…LifecycleConfiguration`, `GetBucketNotification` and
   `PutBucketNotification` to `…NotificationConfiguration`. So `aws s3 ls`
   (`GET /`) is `ListBuckets`.
3. **Candidates** are the operations whose method and path template match,
   whose literal subresource keys are all present, bare (no `=`) and in the
   model's case, or with exactly their value where the `requestUri` gives one
   (`?list-type=2`, `?select-type=2`), and whose required `querystring` and
   `header` members are all present and non-empty.
4. **Every query key** of the request is a subresource key of the candidate,
   one of its `querystring` members, or `x-id`; else the candidate drops out.
   So `?location` drops `ListObjects`, and `uploadId` drops `GetObject` and
   `DeleteObject`; an `id` query key drops the `List…Configurations` of
   analytics, inventory, metrics, intelligent-tiering and annotations.
   `x-id` never picks an operation (inference: S3 ignores it).
5. **Discriminators:** a candidate drops out when the request carries a
   header, even an empty one, that is a required member of another operation
   the method, path and literal keys match, and not a member of this one.
   `x-amz-copy-source` drops `PutObject` and `UploadPart`; an empty one
   leaves no candidate.
6. Exactly one candidate left is the operation. None, or more than one, is
   `Unclassified`.

The matcher test runs every pair of the 13 groups, both directions, plus an
empty required member, a case-variant subresource, a stray key and each
reserved bucket suffix.

### Targets, ARNs and accounts

`SecretId`, SSM `Name`, Bedrock model and job identifiers and every role
member take a full ARN as well as a name. S3 bucket names are global, so a
rule `bucket=acme-*` also matches a bucket an attacker makes in their own
account (spar §1 item 6).

- **ARN parsing.** A target that is an ARN is parsed into partition,
  service, region, account and resource. A partition other than `aws`, or a
  service that does not fit the member, is `Unclassified`. A target given by
  name takes the credential's account and the call's region.
- **S3 owner.** A bucket's account is `x-amz-expected-bucket-owner` (the copy
  source's is `x-amz-source-expected-bucket-owner`, a runtime `s3Location`'s
  its `bucketOwner`, a destination's the `Account`, `AccountId` or
  `BucketAccountId` beside it, a batch inference job's bucket its
  `s3BucketOwner`). Without one, the owner is unknown, and a bucket or
  destination with no owner gets the finding "no expected owner" (C69), unless
  the bucket owner check of section 8 confirms it. The confirmed owner counts
  for grants and the approval page, never for a rule (C-aws-s3-upload-grants).
- **S3 locations in job and command configurations** are bucket targets
  (C69; spar-12 §3.4): each `s3Uri` a Bedrock job create reads or writes,
  and SSM's `OutputS3BucketName` on `SendCommand`, the associations and the
  maintenance window tasks. So a rule or grant scoped by model or document
  does not cover any bucket.
- **Findings** (section 4) for any account in the request other than the
  credential's: an ARN target, a bucket owner, a KMS key
  (`x-amz-server-side-encryption-aws-kms-key-id`, Secrets Manager
  `KmsKeyId`), a destination in a replication, inventory, analytics, logging
  or notification configuration, a Bedrock job's bucket owner
  (`s3BucketOwner`), an automation's `TargetLocations[].Accounts`, and STS
  `AssumeRoot`'s `TargetPrincipal`. A grant to a canonical user id or an
  email address (`id=`, `emailAddress=`, `Grantee.ID`,
  `Grantee.EmailAddress`, a policy's `CanonicalUser`) gets the finding
  "named grantee", since the gate cannot map either to an account.
- **`/aws/reference/secretsmanager/{secret}`.** SSM `GetParameter` and
  `GetParameters` on that name return the Secrets Manager secret (inference:
  from AWS's SSM docs, not read; spar §1 item 6). They classify as
  `secret.read` on `{secret}`, not `parameter.read`. `GetParametersByPath` on
  a path under `/aws/reference/` is `Unclassified` (inference: AWS may not
  serve it, and the gate need not guess). So is `GetParameterHistory` on a
  name under it (C56). Each prefix matches in any case, by `fold`, since the
  gate cannot know whether SSM does (C69).
- **A parameter version or label** (spar-14 §2.3). `GetParameter` and
  `GetParameters` take `name:3` and `name:prod`, by name or ARN (verified:
  botocore's SSM model). A parameter name holds no `:`, so the classifier
  splits what follows the first `:` after an ARN's resource type off every
  SSM parameter name, `GetParameterHistory`'s and a
  `/aws/reference/secretsmanager/` name's included: the target, and so every
  rule, matches the bare name, and the version or label is the fact
  `parameterVersion`, which a grant requires equal.
- **A Secrets Manager reference by ARN** (spar-15 §2.1). A secret named
  after `/aws/reference/secretsmanager/` by ARN gives the target `SecretId`'s
  ARN gives: the name with its 6-character suffix, and the ARN's account
  and region. The ARN's six `:` belong to the name, so the version or label
  is what follows the next one. A reference that is empty, or holds a `:`
  without being a secret ARN in the `aws` partition, is `Unclassified`,
  whether or not SSM accepts it; so is one whose version or label holds a
  `:`, as `a:b:c` (spar-16 §2.2).
- **A secret ARN with no name** (spar-16 §2.1). `…:secret` and `…:secret:`
  are `Unclassified` (`bad-arn`), as `SecretId` and after
  `/aws/reference/secretsmanager/`.
- **A secret's suffix** (spar-16 §3). A secret's full ARN ends in its name,
  `-` and six characters AWS adds. The classifier keeps the name an ARN
  gives as written, `prod/db-AbCdEf`, and a name given by name as written,
  so `prod/db-backup` is its own secret. Section 6 reads the suffix.
- **`BatchGetSecretValue` by filter.** Its input has both `Filters` and
  `SecretIdList` (verified in spar-11). With `Filters` present the target is
  `*`. Only a rule whose secret condition is `*` matches it; a missing or
  unknown target never matches a glob (spar §1 item 9).

### Bedrock inference and S3

`Converse`, `ConverseStream` and `CountTokens` take `s3Location {uri,
bucketOwner}` in image, document, video and audio blocks, seven paths per
operation, and botocore sends it as given (verified in spar-11). Bedrock
then reads the object, with the caller's permissions (inference), and the
model can repeat it back: the data read that `scro.md` §13 item 11 makes
`ask` (spar §1 item 1).

- **Converse family.** The classifier walks the input for every member of
  shape `S3Location`, by shape rather than by a hand list of paths, and adds
  `object.read` for each, with the bucket and key from `uri` and the owner
  from `bucketOwner`. A `uri` that is not `s3://{bucket}/{key}` is
  `Unclassified`.
- **InvokeModel family.** The body of `InvokeModel` and
  `InvokeModelWithResponseStream` is an opaque blob in the model's own
  format (`payload: body`, verified in spar-11), so the gate cannot place an
  S3 URI in it. The classifier reads it as strict JSON and walks it, escapes
  undone (C69; spar-12 §1.1): a key that folds to hold `s3location`, or a
  key or string that folds to hold `s3://`, makes the call `ask` with the
  finding "the body may name an S3 object". A body that is not strict JSON
  makes it `ask` with the finding "body not JSON", as a truncated body does.
  `CountTokens` with `input.invokeModel.body` (verified at 1.42.63) follows
  the same rule.
- **Model documents.** `additionalModelRequestFields` (the Converse family)
  and `StartAsyncInvoke`'s `modelInput` are `document` members the model
  reads as its own input, so the same walk runs over them; an
  `s3Location` there adds the unknown `object.read` beside
  `bedrock.invoke` or `bedrock.async_invoke` (C69). Tool schemas and tool
  results, the other documents, reach the model as text and are not
  walked.
- **A truncated Converse body** is `ask` with the finding "body not read past
  64 KiB", since an `s3Location` past the cut is unseen. Built (C56), each of
  these `ask`s is an `object.read` with bucket and key unknown beside
  `bedrock.invoke`: only a rule that allows `object.read` with no bucket or
  key condition lets it through, and no grant matches it. Every inference
  call of `bedrock.invoke` whose body was cut gets it, `ApplyGuardrail`
  included, so the rule needs no list of which bodies can hold an
  `s3Location`. Converse and
  InvokeModel carry no idempotency token, so the retry keeps the same
  `body_sha256` and rides its approval (section 7).
- **Deploy backstop (inference).** `proxy/docs/deploy.md`'s IAM policy on the
  stored key could deny `s3:GetObject` under the condition `aws:CalledVia`
  `bedrock.amazonaws.com`, for a person who never wants Bedrock to read S3 on
  the key's behalf. The condition key was not checked against the service
  reference (spar §1 item 1). `deploy.md` is the proxy PM's.

### Passed roles

No request is called PassRole. AWS checks `iam:PassRole` on calls that hand a
role to a service (`scro.md` §5). The service reference names them: its
`Operations[].AuthorizedActions` lists `iam:PassRole` with
`iam:PassedToService` (verified, e.g. `CreateModelCustomizationJob` →
`bedrock.amazonaws.com`, `PutBucketReplication` → `s3.amazonaws.com`).

In scope (service reference, verified):

- Bedrock: `CreateModelCustomizationJob`, `CreateModelInvocationJob`,
  `CreateModelImportJob`, `CreateEvaluationJob`, `CreateCustomModel`
  (`roleArn`), `PutModelInvocationLoggingConfiguration`
  (`loggingConfig.cloudWatchConfig.roleArn`), `CreateMarketplaceModelEndpoint`
  and `UpdateMarketplaceModelEndpoint` (`endpointConfig.sageMaker.executionRole`).
- IAM: `AddRoleToInstanceProfile` (the role an instance profile hands to EC2).
- Secrets Manager: `RotateSecret` (`ExternalSecretRotationRoleArn`).
- S3: `PutBucketReplication` (`ReplicationConfiguration.Role`), `CreateAccessGrantsLocation` (S3 Control, out of scope).
- SSM: 16 operations, among them `SendCommand` (`ServiceRoleArn`),
  `CreateAssociation` (`AssociationDispatchAssumeRole`), `CreateActivation`
  (`IamRole`) and `StartAutomationExecution`, whose role sits in a document
  parameter.

The member paths come from the botocore models (verified by walking each
operation's input shapes). The service reference has no member path, and
botocore has no PassRole trait, so a hand-kept table maps each operation to
its role paths. Two tests keep it honest:

- every operation the service reference marks PassRole has an entry, possibly
  empty;
- every string member whose name contains `role` in a vendored model is in
  the table or in a reviewed list of non-roles (e.g. runtime
  `Converse.messages[].role`, STS `RoleSessionName`).

The service reference and botocore disagree in places: S3
`PutBucketNotification` (`InvocationRole`) and
`UpdateBucketMetadataAnnotationTableConfiguration` (`Role`) carry a role
member but list no authorized actions there (verified). The table takes the
union.

A role found becomes `iam.pass_role` with the role name and path as target. A
role member the gate cannot place, such as an XML body it cannot read or an
SSM document parameter, makes `iam.pass_role` `ask` with the role unknown, as
`scro.md` §5 says. The IAM policy on the stored key stays the backstop
(`sigv4.md` §2).

### Secret members: what the classifier never keeps

`sensitive` does not mean secret. 54 operations in scope have `sensitive`
output members that no row names, most of them personal data or log
redaction: names, descriptions, IP addresses, KMS key ids (verified in
spar-11 §1 item 11). Redacting by the flag would hide the KMS key id that a
cross-account finding needs, which the proxy's record shows anyway as a
declared header.

So both the redaction and the upkeep test read a reviewed list,
`packages/core/src/aws/secret-members.ts`: per operation, the input and
output members that carry a secret. It starts from the inputs
`PutSecretValue` and `CreateSecret` `SecretString` and `SecretBinary`,
`PutParameter` `Value`, `CreateLoginProfile` and `ChangePassword` passwords,
`UploadServerCertificate` `PrivateKey`, SSM maintenance-window
`TaskParameters` and the parameters and payloads in
`TaskInvocationParameters` (`RunCommand.Parameters`,
`Automation.Parameters`, `StepFunctions.Input`, `Lambda.Payload` and
`Lambda.ClientContext`, not the task's role, bucket or topic, which a
passed role, target or finding reads; C69), and association and command
`Parameters`; the one-time MFA codes STS `AssumeRole` and `GetSessionToken`
`TokenCode` and IAM `EnableMFADevice` and `ResyncMFADevice`
`AuthenticationCode1` and `AuthenticationCode2`, and `AssumeRole`'s
`ProvidedContexts[].ContextAssertion`, a signed assertion (C69; spar-12
§2.1); the S3 header members that carry a
key or a one-time code: the SSE-C key headers `SSECustomerKey`,
`SSECustomerAlgorithm` and `SSECustomerKeyMD5`
(`x-amz-server-side-encryption-customer-*`, 11 operations) and their
`CopySource…` twins (`x-amz-copy-source-server-side-encryption-customer-*`,
`CopyObject` and `UploadPartCopy`), `MFA` (`x-amz-mfa`: `DeleteObject`,
`DeleteObjects`, `PutBucketVersioning`) and `Token`
(`x-amz-bucket-object-lock-token`: `PutObjectLockConfiguration`,
`PutBucketReplication`) (members and operations verified); the
minted-credential outputs of section 2; and the session outputs
`StartSession` and `ResumeSession` `TokenValue`. A second list holds the
`sensitive` members reviewed as not secret.

- **The declared headers** leave out every header member on the list, so the
  proxy refuses a request that carries one before the gate sees it (P§10).
  SSE-C and MFA delete are unsupported (spar §3 G14).
- **The mint guard markers** are the output secret members of the locked
  rows on the IAM, STS and SSM hosts: `SecretAccessKey`, `SessionToken`,
  `ServicePassword`, `ServiceCredentialSecret`, `Base32StringSeed`,
  `QRCodePNG`, `WebIdentityToken` and `ActivationCode`. `TokenValue` is a
  secret member but no marker, since `ssm.session` is not locked and a
  session a rule allows must get its token.
- **`proxy/docs/testdata/aws_floor.json`**, which the model script writes
  beside `aws_headers.json` (P§8, P§9), holds those markers and the
  never-fetch operations: every operation of `secret.read`,
  `parameter.read`, `ssm.data_read`, `sts.credential_mint`,
  `ssm.credential_mint`, `ssm.snapshot_url`, `ec2.data_read` and
  `ec2.key_pair_mint`, plus Secrets Manager `GetRandomPassword`, which is
  `read` but answers a fresh secret (and EC2 `UserData` and other secret
  members are redacted to byte lengths in `secret-members.ts`). The proxy's
  Go tests pin its marker list and its fetch floor to the file.

- The module never logs a body, never stores one, and never copies a secret
  member into an intent, fact or audit row; the intent shows its byte length
  only, as the `.env` import review does (proxy D155).
- `decisions.test.ts` fails on any `sensitive` member on neither list, and on
  any operation with a secret output member that no row of section 2 names.

### What the classifier returns

Built in 5b step 4 (C56): `packages/core/src/aws/classify/`,
`classifyAwsCall` (the readers, then the classifier) and `classifyAwsRead`.
It takes the credential's account as an option, since the cross-account
finding needs it; without one, every account the request names is
another's. Where this section left a gap:

- **One action per target.** A call naming two instances, keys, parameters
  or secrets gives one action each; two lists give their product. Over 1000
  actions is `Unclassified` (`DeleteObjects` takes 1000 keys).
- **Targets** come from the tables in `classify/targets.ts`, which name
  member paths per service and per operation; a test fails on a path the
  models lack, and on a path listed twice for one operation. Each target
  keeps the member it came from; a target the request names twice, by name,
  account and region, is listed once. A bucket by name has no account until
  `x-amz-expected-bucket-owner` (or the copy source's, or `bucketOwner`, or a
  table entry's `owner` sibling) names one; AWS's own account `aws`, as in a
  managed policy ARN, is never another account. A Bedrock job's model is its
  base model, not the name of the model it makes. `GetParametersByPath`
  targets `{Path}/*`, so a rule must cover the whole path to match; its
  `Recursive: true` is the fact `recursive`, and its `ParameterFilters`, each
  as canonical JSON and sorted, the fact `parameterFilters` (spar-14 §2.2).
  No other operation with a grant reads a set by path, prefix or filter: a
  filtered `BatchGetSecretValue` targets `*`, which gets no grant, and the
  list reads (`DescribeParameters`, `ListSecrets`, `ListObjectsV2`) are
  `read`. A
  table entry marked `selector` (SSM's `Targets`, `TargetLocations`,
  `TargetLocationsURL`, a change request's `Runbooks`) gives no target but
  names its kind, so the policy reads the instance as unknown (section 6,
  "Conditions"; C69), beside any instance the request also names: a
  selector in the request marks each primary action `selectorKinds`
  (spar-13 §1.2). No target and no passed role sits inside a secret
  member; a test fails on one.
- **Facts that change what an action does** (spar-13 §1.1): `createsOnly`
  and `bypassesGovernance` above; `decrypts` on an SSM read with
  `WithDecryption: true`; `versionId` on an S3 object action whose request
  names a version beside its key (a top-level `versionId`, a `DeleteObjects`
  entry's `VersionId`, a copy source's `?versionId=`) and on a Secrets
  Manager call with `VersionId`; `versionStage` with `VersionStage`. The
  intent signs them and a grant keeps them.
- **EC2 settings** (C-aws-ec2-grant-settings): the target tables name only
  some of the ids an EC2 request carries, so the five EC2 actions a grant may
  cover get the fact `settings`: the region and each request member as
  canonical JSON, less idempotency tokens, `DryRun`, `MaxResults` and
  `NextToken`. The fact is absent, so the request gets no grant, when it opens
  a port to the internet, carries a secret member such as `UserData`, launches
  from a launch template or an SSM parameter, names an S3 bucket or a URL,
  names several targets, or is too long to sign.
- **Rows beside the primary**, each in its operation's `also` list
  (`operation-actions.ts`), which the every-operation test checks:
  `CreateUser` and `CreateRole` with a non-empty `Tags` add
  `iam.policy_grant` beside `iam.principal_write`; `CreateSecret` with
  `CrossAccountPrimaryARN` adds `secret.policy_write`; Bedrock `CreateProject`
  and `UpdateProject` with `dataRetention` add `bedrock.logging_write`; the copy source adds
  `object.read`, `RenameObject`'s source `object.delete` in the same bucket;
  `x-amz-acl` or an `x-amz-grant-*` header adds `bucket.acl_write`; an
  `x-amz-object-lock-*` header on `PutObject`, `CopyObject` or
  `CreateMultipartUpload` adds `object.delete` on the object written (C69);
  an inference body or model document that may name an object adds one
  unknown `object.read`. A copy source through an access point is
  `Unclassified`. The every-operation test runs each operation on its
  required members and on every member with two items per list, and fails
  on a row its entry names that no read reaches, an action listed twice, or
  a target value no primary action names.
- **Findings** the classifier computes, on the call: another account (an ARN
  anywhere outside a secret member, an owner or account member, a policy
  document's principal), `*` as a principal or a `NotPrincipal` that allows,
  a policy document it cannot read or whose `Statement`, `Effect`,
  `Principal`, `NotPrincipal`, `AWS` or `CanonicalUser` differs from IAM's
  only in case, a bucket or destination with no expected owner, a named
  grantee, an `AllUsers` or `AuthenticatedUsers` grant, `All` in
  `ModifyDocumentPermission`, public access block flags off, a runtime body
  or model document that may name an S3 object, was not read or is not
  JSON, a put without `If-None-Match: *`, with `createsOnly` on the
  `object.put`, and a delete or retention change with
  `x-amz-bypass-governance-retention: true`, with `bypassesGovernance` on
  each `object.delete` (C69).
- **The S3 owner rule** of section 6 is `bucketOwnerMatches`, for step 6's
  evaluator and grants, with each destination's account beside it in the
  evaluator (`bucketOwnerOf`).
- **`StartAsyncInvoke`'s output URI** gives a `key` target beside its
  bucket, the URI's key, in the bucket owner's account, so a grant can keep
  it (step 6).
- **Secret members** never reach a target, fact or finding; the call keeps
  each one's byte length, the sum of its leaves for a structure.
- **`iam.policy_revoke`'s lock** on a removed `Deny` needs the removed
  document, a section 8 lookup, so it comes with the resolver (step 9,
  built: section 10).

### Model data: vendored, trimmed, kept current

- **Built** (5b step 1): `packages/core/scripts/generate-aws-models.ts`
  writes `src/aws/models.gen.ts`, and the decisions are
  `src/aws/operation-actions.ts`, `secret-members.ts` and `passed-roles.ts`
  (C37).
- **Sources.** botocore's `service-2.json` for the nine service models at a
  pinned botocore tag, from `github.com/boto/botocore` (plain JSON in the repo,
  verified at tag `1.43.123`), the same pattern as the GitHub route table's
  pinned commit (`gate/packages/core/scripts/generate-rest-routes.ts`
  `pinnedCommit`). Plus AWS's service reference
  (`https://servicereference.us-east-1.amazonaws.com/v1/{service}/{service}.json`,
  version `v1.5`), joined to botocore by its `SDK` entries (client name and
  boto3 method), for access levels, `IsPermissionManagement` and
  `iam:PassRole` (spar §3 G3, the source). The service reference has no
  version to pin, so its join is vendored, trimmed to each operation's IAM
  actions and their access levels, in `vendor/aws/service-reference.json`;
  `--refresh-service-reference` fetches it again. Regenerating at the pin
  reads that copy and is byte-identical (C37).
- **Why botocore over the Smithy models** (`github.com/aws/api-models-aws`):
  botocore is what boto3 and the AWS CLI serialize with, so the classifier and
  the e2e client read one model at one version, and `scro.md` §5 already cites
  it. Smithy marks `readonly` on only some operations (49 of 108 for Bedrock,
  verified), so the access levels come from the service reference either way.
- **Trimmed.** `scripts/generate-aws-models.ts` writes
  `packages/core/src/aws/models.gen.ts`: per service the protocol, target
  prefix, JSON version and API version; per operation the HTTP binding, each
  input member's name, location, location name, type and required flag, and
  its `idempotencyToken` and `sensitive` flags; the service reference's IAM
  actions, access level and permission-management flag; the PassRole flag.
  It also writes the declared-header file `aws_headers.json` by P§10's rule,
  and `aws_floor.json` from the secret-member list and the action table
  (above).
  The nine trimmed models in `models.gen.ts` are about 1.4 MB of TypeScript
  at botocore `1.44.15` (measured on disk).
- **Upkeep.** Bump the pin on purpose and regenerate. `decisions.test.ts`
  fails until each operation added since the last pin is decided: in a row of
  the action table, or confirmed as `read` or `write.other`. It also fails on
  the permission-management rule of section 2 and the secret-member rules
  above, and when an operation's access level changes, it gains
  `iam:PassRole`, or a service's `protocols` changes.
- **Cost.** Regenerating fetches the nine model files from GitHub; the service reference comes from the vendored
  copy. `check` reads only the committed files. The AWS model job
  (`.github/workflows/aws-models.md`, C34, C38, C373) runs `--diff` weekly
  against the latest botocore. When an operation in scope is new, removed or
  changed, it writes the diff and drafted rows to the pin's one open issue,
  `[aws models] botocore <pin> to <latest>`, or opens one; a PM bumps the
  pin.
- **An SDK newer than the pin** sends an operation the table does not name.
  The gate denies it (`scro.md` §4, spar §3 G12) with the pinned botocore
  version in the message, so the person knows to update scro.

### Tests

Every action has a test that classifies a real request for it (`AGENTS.md`).
"Real" is captured from botocore: `scripts/capture-aws-requests.py` drives
boto3 at the pinned version with a `before-send` handler that answers locally,
as this doc's captures were made, and writes `aws-requests.fixture.json` like
the GitHub `gh-requests.fixture.json`. It runs by hand, never in CI, so CI
needs no Python. Plus the hostile cases, one `Unclassified` code each: every
refusal of the parser spec (a repeated name per encoding, a case variant, a
member the shape lacks, `x-amz-target` off a json row, a wrong content type,
`content-encoding`, a bad `%`), the S3 matcher cases, a `Version` mismatch, a
path-style and a virtual-hosted S3 request, query authentication, a truncated
body per protocol, a role member it cannot place, a foreign-partition ARN, a
Converse `s3Location`, an InvokeModel body with `s3://`, escaped or not, and
a filtered `BatchGetSecretValue`. `classify/hostile.test.ts` holds the
classifier's own: a request that names an S3 object, an account, a grantee,
an instance or a lock where only a wider look finds it (spar-12 §1 to §3).
A value planted in every secret member reaches no target, fact, finding or
refusal message.

## 4. Approval renderer

No new vault page code. The AWS module supplies `present` (`GatePresenter`
in `gate-module.ts`): sections of JSON Pointers into the signed intent. The
vault page's one renderer for render model version 1
(`proxy/docs/vault-relay.md` §5) draws them and lists every leaf the view
leaves out under "Also signed". C7's "the proxy depends on no gate code"
holds, and D71 stays.

### The intent

Intent version 3 (`vault-relay.md` §4) with AWS actions and targets, plus:

- `credential.account`: the account the credential map gives the credential
  (section 6), and `credential.stamp`, the credential stamp of a mapped
  credential, which a grant keeps (C-aws-initial-map-proposal).
- `request.operation`: the SDK operation, which a grant keeps (C72).
- `request.signing`: the call's `signing`, all three members.
- `request.userAgent`: the client's `user-agent`, which the call carries. The
  agent sets it, so it is a hint only (`scro.md` §5).
- `documents`: each policy document a request carries or a lookup returned,
  as parsed JSON, so the page shows it with the `document` style. A document
  that is not canonical-safe (a non-integer number, which `canonicalize` in
  `vault.js` refuses, or a duplicate key) is a text fact instead.
- `facts`: the operation and its IAM action names, the members the action
  shows, and findings (below). The retry digest (section 7) is keyed and
  stays in the fingerprint, out of the intent (spar-13 §4).

Built in 5b step 8 (C72): `packages/core/src/aws/intent.ts` (`AwsIntent`,
`gatherAwsIntent`, `buildAwsIntent`, `awsRetryRequest`) and `present.ts`
(`awsPresenter`, `awsGrantOffer`, `awsApprovalContext`). Where this section
left a gap:

- **The members shown** are every top-level input member the readers parsed
  but the targets, the idempotency tokens, the policy documents, the secret
  members and the body digests, whose subtrees are cut out wherever they
  sit. A body digest (spar-14 §4.1, `bodyDigestShapes`) is an S3 member
  that holds a hash of a body: `Content-MD5`, each `x-amz-checksum-*`, a
  part's `ETag` and checksums in `CompleteMultipartUpload`, and an object's
  ETag in `If-Match`, `If-None-Match` and their copy, rename and annotation
  twins. Each is an unkeyed hash a reader could test guesses at the body
  against, as C86 keeps none; unlike a secret member, the proxy process
  still forwards it to S3. A test fails on an S3 input shape that looks
  like a digest and is not on the list. `x-amz-content-sha256` never
  reaches the gate (the proxy process replaces it), nor does a trailer
  checksum (`aws-chunked` is refused). A blob shows
  its byte length, and a value past 4096 characters is cut. One rule for every
  action rather than a member list per row, so a row the table above names
  and `write.other` show what the request carries.
- **LLM inference payloads (`C-llm-payload-visibility`):** for `bedrock-runtime`
  `Converse`, `ConverseStream`, `InvokeModel`, and `InvokeModelWithResponseStream`,
  `packages/core/src/llm-payload.ts` extracts structural `llm:*` facts (zero
  model catalogs) inside `"What the request carries"` as `style: "agent"`.
  Strict JSON-object `InvokeModel` / `InvokeModelWithResponseStream` blob bodies
  are parsed via `parseStrictJson`; truncated, invalid, or non-object bodies
  fail closed to `"N bytes"` and `request:unshown`. Tool/connector keys
  matching `/(authorization|api[-_]?key|apikey|token|secret|password|credential|headers)/i`
  are scrubbed and named in `request:unshown`. High-risk built-in or remote
  tools (`computer_use`, `bash`/`shell`, `text_editor`, `code_execution`, remote
  `mcp_servers` / `type: "mcp"`) emit gate-computed category findings
  (`finding:llm-high-risk-tool`) above the decision without echoing raw names or
  URLs. `payloadVisibility` (`"summary" | "redacted" | "full"`, absent default
  `"summary"` on AWS) is person-only (excluded from `AwsPolicyEdit` and
  preserved verbatim by `applyAwsEdits`); reducing visibility sets `loosens: true`.
  Omitted earlier turns in `summary` mode and omitted prompts in `redacted` mode
  go into `request:policy-redacted`, sharing the `<= 16`-name / `<= 64`-char
  overflow guard with `request:unshown` and `request:truncated`.
- **Each action** signs its targets as a grant keeps them (name, ARN, account,
  region; the account absent when unknown) and the classifier's facts
  (`createsOnly`, `unplacedRole`, `bypassesGovernance` and the rest of
  `AwsActionFacts`), so the grant offer and
  `approval.finish`'s grant check rebuild the action from the signed bytes
  (`awsIntentCallAction`).
- **Documents** are the policy document members (`AssumeRolePolicyDocument`,
  `Policy`, `PolicyDocument`, `ResourcePolicy`, `resourcePolicy`). The
  module hands them, and step 9's looked-up ones, which the decision's
  actions carry, from `gatherIntent` to `buildIntent` in the generic
  `GatheredIntent.documents`.
- **Loophole warnings**: policy-change views and grant-bundle ceremonies
  show them (section 6). Newly built single-request approvals omit
  `loophole:<action>` facts (`C-loophole-warnings-policy-only`); presenters
  keep displaying any legacy `loophole:` fact on an already-pending signed
  intent.
- **Context**, unsigned: each finding as a `danger` line, "Not waiting", and
  why no grant is offered (unsigned grant loophole warnings were removed by
  C-loophole-warnings-policy-only).
- **`gatherIntent`** reads and classifies the call again, since the decision
  carries neither findings nor members; a failure is unreviewable, so the
  gate denies.

### What each approval shows

| Action | Shown, signed |
|---|---|
| every AWS ask | hero: action, operation, IAM action names, the main target and its account; account and region; the credential; agent, `user-agent`, method, URL, body digest |
| `iam.pass_role` | the role; the service it is passed to (`iam:PassedToService`); its trust policy and the names of its attached and inline policies (lookup) |
| `bedrock.job_create` | job and model names, input and output S3 URIs, the role (with `iam.pass_role`) |
| `bedrock.logging_write` | the destination bucket or log group, what is logged, the current configuration (lookup) |
| `iam.principal_write` | the principal; for `CreateRole`, its trust policy as a document |
| `iam.policy_create`, `iam.policy_revoke` | the policy document created or removed (lookup for a removal) |
| `bucket.policy_write`, `secret.policy_write`, `ssm.policy_write` | the current and the new policy as documents (lookup for buckets and secrets); for `ModifyDocumentPermission`, the account ids added and removed |
| `bucket.acl_write`, `bucket.public_access_write` | the current and the new grants, ownership or flags (lookup) |
| `bucket.export_write`, `bucket.lifecycle_write` | the new configuration as a text fact; each destination bucket, account and role |
| `ssm.node_write` | the document, window target or setting and its new value |
| `object.read`, `object.put`, `object.delete` | bucket, key and owner; a copy's or rename's source; for a put, "creates only" or the overwrite finding (section 2); for a runtime read, the model and the block the `s3Location` sits in |
| `ssm.run`, `ssm.session` (only when a rule makes them `ask`) | the document and its version, the instances or the target selector, the passed role; the parameters by byte length only, since they are secret members, so the person sees which document runs and not its commands |
| `secret.read`, `parameter.read`, `secret.write`, `parameter.write`, `ssm.data_read` | the secret, parameter, command or document names; never a secret member's value, only its byte length |

**Findings** are facts the gate computes and signs, each mirrored as a
`danger` context line: a principal `*` or another account than the
credential's anywhere in the request (section 3); an S3 bucket with no
expected owner; a `Deny` removed; a grant to `AllUsers` or
`AuthenticatedUsers`, or to a canonical user id or email address; `All` in
`ModifyDocumentPermission`; a public access block flag turned off; a role
trusted by another account; a runtime body or model document that may name
an S3 object, was not read past 64 KiB or is not JSON; a put that may
replace an object; a delete that bypasses governance retention; an EC2
`DryRun=true` check (`dryRun` fact, classified as `read`); and the EC2
findings (`public-ingress` for `0.0.0.0/0` or `::/0`, `user-data-present`
with byte length only, `delete-on-termination`, `imds-v1-allowed`, and
`public-ami-or-snapshot`). They are the gate's reading, so the person sees the
documents beside them. A finding that triggers a loophole warning (section 6)
also signs the warning as a fact.

**What the page checks itself** (`vault-page-rendering.md` §2): the request
record's `gate`, `agent_id`, `method`, `url` against `request.sentUrl`,
`body_sha256` and the candidates, as for GitHub. For JSON protocols the
record's headers carry `x-amz-target`, which names the operation (own). For
`query` the operation sits in the body, which no record holds, so it is
trust (P§12). The page also checks `request.signing` against the record's
`signing` (P§12).

**What the assertion covers**: the gate D50 challenge over the canonical
intent above, the grant or `null`, and the nonce (`vault-relay.md` §3), as for
GitHub. Context lines, the findings' tone and the grant's label are not
signed. The body is covered only by its digest, so a secret member is signed
as part of that digest and never shown.

An AWS ask is never held, so the record reads "not waiting". The model adds a
context line saying the agent was told to run the request again once it is
approved.

## 5. Refusal bodies

The gate writes every AWS deny and ask refusal in the protocol's error
template; the proxy checks it byte for byte (P§10, "§1 Authorize call: add
after the 200-status deny shapes"), as `checkDeny200`
(`proxy/internal/gate/deny.go`) checks GitHub's 200 shapes against
`okDenyAnswer` (`gate/apps/web/src/server/github/answers.ts`). The AWS
module's `answers.ts` builds them:

| Protocol | `content_type` | `body` | Codes | botocore reads |
|---|---|---|---|---|
| `query` | `text/xml` | `<ErrorResponse xmlns="{model xmlNamespace}"><Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error><RequestId>{request_id}</RequestId></ErrorResponse>` | `AccessDenied`, `ScroApprovalPending` | `botocore/parsers.py` `QueryParser._do_error_parse` |
| `ec2` | `text/xml` | `<Response><Errors><Error><Code>{code}</Code><Message>{message}</Message></Error></Errors><RequestID>{request_id}</RequestID></Response>` | `AccessDenied`, `ScroApprovalPending` | `botocore/parsers.py` `EC2QueryParser._do_error_parse` |
| `json` | `application/x-amz-json-{jsonVersion}` | `{"__type": "{code}", "message": "{message}"}`, no other member | `AccessDeniedException`, `ScroApprovalPending` | `BaseJSONParser._do_error_parse` |
| `rest-json` | `application/json` | the same object | `AccessDeniedException`, `ScroApprovalPending` | `RestJSONParser._do_error_parse`: `x-amzn-errortype` is absent, so `__type` stands |
| `rest-xml` | `application/xml` | `<Error><Code>{code}</Code><Message>{message}</Message><RequestId>{request_id}</RequestId></Error>` | `AccessDenied`, `ScroApprovalPending` | `RestXMLParser._parse_error_from_body` |

- **Codes pair with the protocol** (spar §2 row 6). A deny is `AccessDenied`
  on `query`, `ec2` and `rest-xml`, `AccessDeniedException` on the JSON protocols.
  The ask refusal is `ScroApprovalPending` on all five; the code is fixed
  (spar §3 G9).
- **Status 403** for both. The flow's other statuses map: 409 stays, and 429
  (the pending cap, `gate/apps/web/src/server/authorize/flow.ts`) and any
  5xx become 403, since botocore's legacy mode retries 429, 500, 502, 503, 504
  and 509 (`botocore/data/_retry.json` `__default__`, `max_attempts` 5).
- **`pending_approval`** (P§10, "§1 Authorize call"). Every deny the gate
  process answers, on every gate and every path, GitHub's included, carries
  the required JSON boolean `pending_approval`; an `allow` never carries it.
  It is `true` exactly when the deny opened or joined an approval that is
  still pending as the deny answers, so that approval names this call: the
  AWS ask refusal, GitHub's `waiting`, and `abandoned` while its approval is
  pending. It is `false` on every other path: `changed`, `expired` and
  `denied-by-person`, which name an approval that is no longer pending; the
  pending cap; `unreviewable`, `policy`, `unclassified` and `credential`; and
  the `no-gate` and `malformed` denies outside the flow. The flow sets it
  from the outcome, not from whether `deny` was given an approval id
  (`gate/apps/web/src/server/authorize/flow.ts` `deny`). The proxy rejects a
  deny without it, or with any other value, as an invalid answer (503), and
  orders its request table by it (P§10, "§5 Relay"), so the proxy reads no
  gate vocabulary and GitHub's waiting records get the same protection
  (spar §3 G9).
- **Never retried.** Standard mode retries throttling codes
  (`botocore/retries/standard.py` `ThrottledRetryableChecker`), transient
  codes and 500–504 (`TransientRetryableChecker`) and modeled retryable errors
  (`ModeledRetryableChecker`). Legacy adds per-service codes: S3
  `RequestTimeout` and `BadDigest` on 400, STS `IDPCommunicationError`. None
  matches. `gate/apps/web/scripts/check-aws-refusals.py` checks it against
  the pinned botocore (1.44.15) with a `before-send` handler that answers locally with
  every accepted entry of `aws_denies.json`, all five shapes with each code:
  exactly one attempt and a `ClientError` with the code and message intact in
  legacy, standard and adaptive modes, and five attempts in legacy when the
  same body comes with 429 (verified). It runs by hand at each botocore bump,
  never in CI:
  `uv run --no-project --with botocore==1.44.15 --with boto3==1.44.15 python -I gate/apps/web/scripts/check-aws-refusals.py`.
  P§10 item 6 agrees at 1.42.63.
- **Default mode.** botocore 1.44.15 defaults to `standard`
  (`botocore/configprovider.py`, `retry_mode`); 1.43.123 defaulted to
  `legacy` unless `AWS_NEW_RETRIES_2026=true` (verified). The refusal holds
  in both, and in adaptive. Other SDKs' retry rules are unverified; the
  5c e2e runs boto3 and the AWS CLI only.
- **S3 redirects** act on 301, 302, 307, `PermanentRedirect` and two 400
  codes (`botocore/utils.py` `S3RegionRedirectorv2.redirect_from_error`), never
  on 403. A `HEAD` refusal has no body, so botocore shows only the status.
- **Message.** `scro: …`, the first line the action and target, then what to
  do, as the GitHub shapes. Control characters but LF are dropped. In XML,
  `answers.ts` writes `&`, `<` and `>` as `&amp;`, `&lt;` and `&gt;` and no
  other entity; a quote stays a quote. The message is then cut to at most
  4096 characters, never inside an entity, and is never empty (P§10's bound).
  `aws_denies.json` holds a message with a quote and an over-long message, and
  `answers.ts` runs that file (spar §2 row 5). botocore prints `An error
  occurred (ScroApprovalPending) when calling the CreateModelCustomizationJob
  operation: scro: …`; `check-aws-refusals.py` checks both messages and that
  print (verified).

### The ask refusal

`scro.md` §5: an AWS ask answers at once. The flow opens or joins the
approval, notifies as usual, and does not hold: the module declares
`holdMillis: 0` (a new `GateModule` member; GitHub keeps 90 s). The refusal
reads:

```
scro: bedrock.job_create (bedrock:CreateModelCustomizationJob) on job j is waiting for approval (approval apr_…)
Approve it at https://ui.example.com/approvals/apr_…, then run the same request again within 15 minutes.
```

A call with several actions that ask names each, `scro: a request with
bedrock.job_create (bedrock:CreateModelCustomizationJob) on … and
iam.pass_role (bedrock:CreateModelCustomizationJob) on role … is waiting for
approval (approval apr_…)` (C82). The approval reads as one no call holds
on, so approving lets one retry through (glossary: hold). The retry matches it by the fingerprint of section
7, then the re-check classifies it again before the approval is consumed
(`flow.ts` `consumeApproved`).

## 6. Policy defaults and locked actions

- **Default policy:** each action's default mode from section 2. The locked
  rows are `deny` in every policy. No rule, grant or proposal loosens them.
- **Rule scope:** account, region and resource ARN pattern, as `scro.md` §4
  has it (spar §2 row 9). The account is the target's (section 3), not the
  credential's, so a rule for the person's account never matches another
  account's secret named by ARN. An ARN pattern matches a target the request
  names by ARN, or one whose ARN the classifier can build exactly (no IAM
  path it cannot see). Otherwise the pattern cannot be evaluated: an `allow`
  rule with it does not match, and an `ask` or `deny` rule does, so the
  doubt fails closed.
- **Conditions** match target names by glob: role, user, group, policy,
  bucket, key, secret, parameter, model, job, guardrail, document, instance.
  A missing
  or unknown target matches only `*`. Rules are per gate, so the AWS rule
  shape does not touch the GitHub one (C12).
- **S3 owner.** A rule or grant that names a bucket matches only when the
  request's bucket owner (section 3) equals the account the credential map
  gives the credential. Otherwise the call is `ask` with the finding, never
  `allow` (spar §1 item 6).
- **Credential map:** each AWS credential names its account, signed with the
  policy, as the GitHub map names an owner (gate D182). The policy page checks
  it with `GetCallerIdentity` (section 8), and an authorize call checks it
  again once the key pair is sealed again (C85, "Credential map" below). One
  AWS candidate per call; a call with several is denied (spar §3 G11).
- **Grants** (C31). The person picks the width and the limit on the vault
  page; the offer starts at `exact`. Widths (glossary: grant width):

  | Action | Widths | Cap |
  |---|---|---|
  | `object.put` | `exact`, `keyPrefix` | 60 minutes, 50 uses |
  | `read` | `exact` (when tightened to `ask`) | 60 minutes, 50 uses |
  | `bedrock.invoke` | `exact`, `exactAnyOp`, `baseModel` (`480 min / 50,000`); `exactAnyRegion`, `baseModelAnyRegion`, `anyModel` (`240 min / 10,000`); `anyModelAnyRegion` (`60 min / 2,000`) (guardrail-only ops omit `baseModel`/`anyModel`) | 480 minutes, 50,000 uses (per-width caps tighter when widened) |
  | `object.read` | `exact`, `keyPrefix` | 60 minutes, 20 uses |
  | `bedrock.async_invoke` | `exact`, `keyPrefix`, `baseModel` (`60 min / 20`); `exactAnyRegion`, `baseModelAnyRegion`, `anyModel`, `anyModelAnyRegion` (`15 min / 10`), all under the S3 owner rule | 60 minutes, 20 uses (per-width caps tighter when widened) |
  | `object.delete`, `secret.read`, `parameter.read` | `exact` | 60 minutes, 20 uses |
  | every other AWS ask | none: each request needs its own approval | `none` |

  - `exact` is the same operation on the same targets, account and owner.
  - A grant of any width covers only the key pair it was given for: its scope
    names the credential id and the credential stamp, and a request that goes
    out with another credential, or with a key stored again, asks. A grant
    whose scope names no key pair covers nothing
    (C-aws-initial-map-proposal).
  - Composable Bedrock widths (`bedrock.invoke`, `bedrock.async_invoke`)
    normalize cross-region inference profile ids strictly through
    `bedrockBaseModel()` (`gate/packages/core/src/aws/bedrock.ts`) using the
    case-sensitive prefix allowlist `global.`, `us.`, `eu.`, `apac.`, `jp.`,
    `au.`, `ca.`, and `us-gov.`. When `target.arn` is present, only anchored
    `inference-profile/<prefix>.<id>` and `foundation-model/<id>` ARNs resolve;
    opaque `application-inference-profile/*`, `custom-model/*`,
    `provisioned-model/*`, `imported-model/*`, and `prompt-router/*` ARNs fail
    closed. Absent matchers on `AwsGrantScope` default to `"exact"`. Widened
    Bedrock widths auto-widen `operationMatch` to `"anyAction"`, disclose every
    widened axis verbatim in the signed sentence and lock the UI Operation
    control to match, and drop widened `model`/`region` leaves from
    `targets.model`. Policy rules support exact `when.baseModel` matching with
    no wildcards, and Stop-asking drafts name concrete model/region/account
    entities without `"whole account"` mislabels.
  - `keyPrefix` is the same bucket and owner, and any key under the
    approved key's parent: the key through its last `/`. A key with no `/`
    gets `exact` only, so no width reaches a whole bucket. Deletes get no
    `keyPrefix`, so a grant can allow puts under a prefix while deletes there
    still ask (C31).
  - A grant matches only under the S3 owner rule above, and a policy cap
    lower than the table's wins (`composableGrantCapForWith`,
    `packages/core/src/policy.ts`, enforcing `none-wins` when any built-in
    `widthCap` or base cap is `"none"`).
  - Multi-entity AWS actions (`bedrock.invoke`, `bedrock.async_invoke`,
    `object.read`, `object.put`, `secret.read`, `parameter.read`) declare
    gate-owned `ScopeAxis` descriptors (`packages/core/src/aws/scope-axes.ts`)
    carrying Pattern A color tokens (`a`/`b`/`c`) and `#76` `observable`
    metadata; hero and compact queue target chips derive strictly from those
    descriptors over scro-verified structured target fields (D29).
  - **What the vault page shows**: the grant offer of render model version
    1 (`vault-relay.md` §5), with no new page code. Each choice is one width;
    the `keyPrefix` choice's label and view name the bucket, the prefix and
    the owner account, tone `warning`, since it covers keys the person never
    saw. The limit control starts at 30 minutes and 5 uses within the cap
    (C19). `approval.finish` rebuilds the scope from the width and limit and
    refuses any other, as `checkedGrant` does for GitHub
    (`gate/apps/web/src/server/vault/approval.ts`). Unsigned grant loophole
    warnings are no longer added to approval context
    (C-loophole-warnings-policy-only).
- **High-impact** (proposals making them `allow` must carry only that one
  edit, show in red and require confirmation before signing, as GitHub's
  `highImpactActions`): `iam.pass_role`, every `iam.*` write, the data reads
  (`object.read`, `secret.read`, `parameter.read`, `ssm.data_read`),
  `bedrock.job_create`, `bedrock.spend_commit`, `bedrock.logging_write`, the
  policy, ACL and public access writes, `ssm.policy_write`, `ssm.node_write`,
  `bucket.export_write`, `bucket.lifecycle_write`, `secret.write`,
  `parameter.write`, `ec2.data_read`, `ec2.instance_write`,
  `ec2.network_write`, `ec2.storage_write`, `ec2.key_pair_write`,
  `ec2.tag_write`, `ec2.policy_write` and `write.other` (spar §3 G17), and every `deny` row.

Built in 5b step 6 (C68): `packages/core/src/aws/actions.ts` (grant caps,
warnings, high-impact), `policy.ts` (rules, credential map, default policy,
`evaluateAws` over the generic evaluator), `grant.ts`, `recheck.ts` and
`policy-diff.ts` (the effective diff, `awsPolicyChange`,
`awsAgentProposalIssue`). Where this section left a gap:

- **A rule reads facts, not targets** (`ruleFacts`). The account is the one
  every target is in, a target by name in the credential's, an action with
  no target in the credential's; targets in two accounts or an unknown one
  leave it unknown. The region likewise, the call's for no target. The
  resource is an S3 object's or bucket's ARN, or the one target's ARN as
  the request named it; two targets but an S3 object's have none, so scope
  `ssm.run` by its `document` and `instance` conditions.
- **Doubt** (an unknown account, region, resource or name) matches only `*`
  in an `allow` rule and matches in an `ask` or `deny` rule, as for an ARN
  pattern.
- **Conditions** are the thirteen above for every action; a command,
  destination, log group, provider, setting or window is matched by the
  resource only. A kind the operation's input never names matches only
  `*`; a kind it names that the request leaves unknown is in doubt
  (instances picked by `Targets`, `ResumeSession`, an object a Bedrock body
  may name; spar-12 §1.4), so a `deny` on `instance: i-prod*` catches a run
  by tag. A name that stands for a set, `*` of a filtered
  `BatchGetSecretValue` or `{Path}/*` of `GetParametersByPath`, matches an
  `allow` only when the pattern covers the set and an `ask` or `deny` when
  they overlap. IAM names (role, user, group, policy) match ignoring case,
  as IAM compares them, so a `deny` on `Prod-Admin` does not miss
  `prod-admin`. A resource pattern on an IAM role, user, group, policy or
  instance profile ARN matches its name ignoring case too; an `ask` or
  `deny` also matches its path in any case, an `allow` only exactly
  (spar-13 §1.4). The effective diff picks its resource samples apart
  ignoring case, so no sample falls inside an IAM ARN pattern that differs
  from its own only in case (spar-17 §2). A selector beside a named instance leaves the instance in
  doubt (spar-13 §1.2), so an `allow` on `i-dev*` does not match it.
- **A secret's suffix** (spar-16 §3). A secret target read from an ARN
  whose name ends in `-` and six characters has two readings: the name and
  ARN as written, and both without those seven characters. An `ask` or
  `deny` rule matches either, by its `secret` condition and by `resource`,
  so a `deny` on `prod/db`, or on the ARN `…:secret:prod/db`, catches a read
  by the full ARN `…:secret:prod/db-AbCdEf`, by `SecretId`, any other
  Secrets Manager member and `/aws/reference/secretsmanager/`. Any six
  characters after the last `-` count, since matching too much only
  tightens an `ask` or `deny`; a partial ARN to `prod/db-backup` meets a
  `deny` on `prod/db` too. An `allow` rule and a grant match only as
  written: an `allow` on `prod/db` leaves a full-ARN read of it at `ask`,
  since the gate cannot tell a suffix from the end of a name without a
  lookup. The reverse is not read: a rule written with a suffix does not
  match the bare name, since it cannot tell `prod/db-backup` from
  `prod/db`'s suffix; the policy page warns instead (Loophole warnings).
  Rules rank by their own patterns, not by the reading they matched, so an
  exact `allow` on `prod/db-AbCdEf` beside an exact `deny` on `prod/db` lets
  that full ARN through: the allow names what the call names (spar-17 §4).
  The effective diff samples the second reading (spar-17 §2): each exact
  `secret` pattern or secret resource ARN `P`, and each text `P` before a
  `-` in one, adds samples named `P-` and six characters, read without the
  suffix as `P`, one inside each pattern that starts with `P-` and holds
  such a name, an exact one included, and one outside them all. So removing
  a `deny` on `prod/db` beside an `allow` on `prod/db-*` shows `prod/db (by
  full ARN matching prod/db-*): deny → allow`, and a proposal doing so must
  carry only that one edit, shows in red and requires confirmation before
  signing. The text before a `-` covers a full ARN inside `…:secret:prod/db-*`
  whose bare ARN `…:secret:prod/db` lies outside it (C114).
- **The S3 owner rule** applies to an `allow` rule whose `bucket` or `key`
  condition or resource is not `*`. When the owner differs, the rule still
  matches but decides `ask`, so a wider `allow` cannot take over; `ask` and
  `deny` rules match as written. A credential the map gives no account never
  matches an owner. A destination counts as the bucket does: a replication,
  export, log or notification destination in another or an unknown account
  makes the owner differ (spar-13 §1.3).
- **The credential map** is `credentials: [{credential, account}]`. A
  candidate the map does not name has an unknown credential account. Only
  rules scoped `*` can allow targets whose account is unknown. The candidate
  gets no grant and its asks are denied without an approval (spar-14 §2.1).
  An agent may propose the first entry of one unmapped credential its machine
  holds (`MapCredential`, alone in its proposal). scro checks the account with
  `GetCallerIdentity`, shows what the mapping changes in red, and checks both
  again before it stores the version. Only the person changes or removes an
  entry (C-aws-initial-map-proposal).
- **The account check's record** (C85, spar-13 §3.3): the gate keeps, per
  credential and outside the signed policy, what its last account check read:
  the credential stamp of the key pair and the account `GetCallerIdentity`
  named, or that the check failed (`account-check.ts`, `account-checks.ts`,
  table `account_checks`). The policy page's check records each account it
  reads. An authorize call maps its candidate only while the candidate's
  credential stamp is the one read and the account read is the mapped one.
  A check that reads the call's stamp in another account denies the call
  before classification (C-aws-placeholder-selection). Without a verified
  account for the stamp, the call sees the policy without that map entry
  (`ServedGate.policyFor`), so the candidate is unmapped. An S3 lookup needs
  an expected bucket owner, which the request can supply. A stamp the record
  does not hold, a sealed-again key pair, is checked inline
  in that call through the read-through fetch, in the call's own region
  (spar-14 §3.1; the record's region is never reused), within 10 s: it
  re-confirms only when the fetch answer's `credential_stamp` is the call's
  and the account is the mapped one. Concurrent calls for the same
  credential and stamp share one check (spar-14 §3.2), and wait on it no
  longer than its 10 s deadline; registering the check and arming its
  completion is one uninterruptible step (spar-15 §2.3). After a failed
  check the stamp stays unmapped without a fetch for 30 s
  (`accountCheckBackoffMillis`), then the next call checks again. A key pair
  read in another account is denied without another fetch for that stamp
  until the person signs a mapping to it. A
  re-confirmation never widens access past what the person signed, so it
  needs no passkey.
- **An approval rides only a call mapped to the account it signed**
  (spar-14 §2.1). An approval lets a call through only when the intent's
  `credential.account` equals the account the call's policy maps
  (`awsIntentMatchesCredential`); none on either side is a mismatch. So an
  approval never reaches an account the person did not approve it for, and
  an ask with an unmapped candidate is denied at once without an approval,
  since none could let it through (`awsUnapprovable`). The deny explains
  whether the policy lacks a mapping or the gate could not verify the
  account (spar-15 §2.2). For a verified mismatch, the deny names both
  accounts so the person can re-map the credential. The same rule holds
  wherever a stored approval meets a credential: a retry does not join a
  pending approval of another account, which expires so a new one opens;
  `approval.begin` and `approval.finish` expire and refuse (`not_pending`)
  an approval whose credential the policy in force, or the last account
  check, now puts in another account (`awsCredentialMoved`); and the
  re-check runs only after that match. A grant keeps the account and
  the key pair, and covers only a call mapped to that account with that key pair.
- **Every lookup answer names the call's stamp** (spar-14 §3.3): a lookup
  whose fetch answer carries another `credential_stamp` than the call's, or
  none, fails, so a key pair sealed again between the authorize call and a
  lookup never gives the approval or the re-check another account's
  documents.
- **Grants** keep the SDK operation, the credential's account, id and stamp, each
  target's name, ARN, account and region, and the approved action's facts
  (`awsFactsCovered`, spar-13 §1.1, spar-14 §2.2): a call whose facts
  differ asks. Three facts may only narrow: a grant from a create-only put
  covers only create-only puts, one from a put that may replace covers
  both; one from a read that does not decrypt covers only such reads, one
  that decrypts covers both; one from a one-level path read covers only
  such reads, a recursive one covers both. Every other fact, `versionId`,
  `versionStage`, `parameterVersion` and `parameterFilters` among them, must
  be equal. A grant needs the credential's account; an S3 action's
  grant needs its bucket and key, its owner, named by the request or
  confirmed by the bucket owner check, the credential's account; a
  target named `*` (a filtered `BatchGetSecretValue`) or an action a
  selector picks targets for gets none. `keyPrefix` covers deeper keys too.
  `approval.finish`'s check is `checkedAwsGrant`.
- **An upload grant covers the whole upload** (C-aws-s3-upload-grants): an
  `object.put` grant from `PutObject`, `CreateMultipartUpload`, `UploadPart`,
  `CompleteMultipartUpload` or `AbortMultipartUpload` covers all five on its
  key or key prefix (`operationMatch: "upload"`), each for one use; a grant
  from a create-only put covers only create-only calls. Any other `object.put`
  operation, a copy among them, keeps its one operation.
- **An EC2 grant repeats one request** (C-aws-ec2-grant-settings):
  `ec2.data_read` and `ec2.tag_write` for at most 1 h and 20 uses,
  `ec2.instance_write`, `ec2.storage_write` and `ec2.network_write` for 15 min
  and 10 uses, each with the same `settings`. The other EC2 rows get no grant.
- **High-impact** adds `iam.credential_remove` and `iam.federation_remove`
  (every `iam.*` write); `awsAgentProposalIssue` also flags credential-map
  changes as high-impact. `AwsPolicyEdit` has one edit for the credential
  map, `MapCredential`, which gives an unmapped credential its first account.
- **A rule with no scope** ties with the default rule of its action, and the
  stricter wins: a person's `allow` names an account, region, resource or
  condition, or replaces the default.
- **The grant choice's warning** (`grantLoopholeContext`) is no longer added
  to approval ceremonies (C-loophole-warnings-policy-only).
- **Governance bypass** (C72): an `allow` rule decides at most `ask` for an
  `object.delete` that bypasses governance retention, through the same
  `atLeast` as the S3 owner rule, since no rule can name the bypass; and no
  grant width fits it, so each such delete takes its own approval.

### Loophole warnings

A loophole warning (glossary) names the risk of an action whose legitimate
use can also leak access outside scro, and a narrower alternative
(`gate/AGENTS.md` "Locking an action").

**How a module declares one.** The generic `ActionMeta`
(`gate/packages/core/src/policy.ts`), which every module's `rules.meta`
returns, gains an optional member `loophole: { risk, narrower }`, two plain
texts. The core reads it the same way for every gate, so the policy page
and the vault page need no module code to show it. A warning that depends
on the request, such as a resource policy that names `*`, is declared on
the action all the same, since a rule that allows the action allows that
request too; the classifier's finding then marks the approvals it applies
to.

**Where it shows:**

- **The policy page** (UI origin): beside every rule that allows an action
  with a warning, in the editor, the effective diff and an agent's
  proposal. (Live grants on Now omit loophole warnings under
  C-loophole-warnings-policy-only.)
- **The vault page, policy ceremony:** one `danger` context line per such
  loosening, under render model version 1, so the person reads it at the
  tap. The context is unsigned, like the loosening lines it sits by.
- **The vault page, approval ceremony:** when the request's finding
  triggers the warning, `gatherIntent` adds it as a signed fact, which the
  presenter shows in a `danger` section; a grant choice for an action with
  a warning adds it as a context line (above).

**A rule's own warning.** The policy page's rule list also warns beside an
`ask` or `deny` rule whose `secret` condition, or Secrets Manager
`resource` ARN, ends in `-` and six characters (`secretSuffixWarning`,
spar-16 §3): if those are AWS's suffix, the rule misses calls that name
the secret without them; write the bare name to catch both. It depends on
the rule, not the action, so it is not an `ActionMeta.loophole`. For each
such rule a version adds or changes, the policy page's review, the AWS
proposal page and the vault page's policy ceremony show it too, before the
tap (`awsRuleWarnings`, spar-17 §3): the ceremony as an unsigned `warning`
context line after the loophole lines. It widens nothing, so it is not
among the loopholes and needs no loosening confirm.

**The AWS warnings:**

| Action | When | Risk | Narrower alternative |
|---|---|---|---|
| `ssm.run` | always | The command runs on the node and can read the node role's credentials from instance metadata, which then work without scro | Scope the rule to named documents and instances. Never name `AWS-RunShellScript` or `AWS-RunPowerShellScript`, whose parameters are any command. Or run on nodes whose role grants only what the agent may do |
| `ssm.session` | always | A shell on the node, with the same reach to the node role's credentials, and its commands never pass the gate | Scope the rule to named instances and a session document that runs a fixed command, or use `ssm.run` with a named document |
| `ssm.node_write` | always | It changes what a document runs or which role SSM uses, so it widens every rule that allows `ssm.run` by that document | Keep it `ask` for the documents a run rule names |
| `ssm.snapshot_url` | always | The answer is a presigned link that works without the proxy | Scope the rule to named instances |
| `secret.read`, `parameter.read` | always | The value may be a credential, which then works without scro | Scope the rule to named secrets or parameters that hold no credential; store a credential in the vault, so the agent uses it through scro |
| `bucket.policy_write`, `secret.policy_write`, `ssm.policy_write` | the document, or `ModifyDocumentPermission`, names `*` or another account (C31) | Access for principals outside the credential's account, whose calls never pass scro | Name the exact accounts and actions, or share through a role in the person's account |
| `bucket.acl_write`, `bucket.public_access_write` | a grant to `AllUsers`, `AuthenticatedUsers` or another account; a public access block flag turned off | The same, for the whole bucket | Keep the public access block on, and share by a bucket policy that names exact accounts |
| `ec2.data_read` | always | The value may be a credential, which then works without scro | Avoid storing secrets in user data or instance consoles, and scope the rule only to specific non-sensitive operations or instances |
| `ec2.network_write` | `0.0.0.0/0` or `::/0` ingress or rule update (`public-ingress`) | Opening ingress to `0.0.0.0/0` or `::/0` exposes instances directly to the internet, outside scro | Restrict ingress CIDRs to specific private subnets or allowlisted addresses instead of `0.0.0.0/0` or `::/0` |
| `ec2.key_pair_mint` | always | The response carries a private SSH key that grants access to instances outside scro | Generate a key pair locally and call `ImportKeyPair` with the public key, or use SSM Session Manager |
| `ec2.policy_write` | always | A document or permission that names `*` or another account gives access to principals outside the credential's account, whose calls never pass scro | Keep AMI and snapshot block public access enabled, and share only with exact AWS account IDs |

**The GitHub gate under the same rule.** Listed for the PMs, not changed
here (`gate/packages/core/src/github/actions.ts` `actions`, operations in
`classify/rest-actions.ts`); each change needs a decision in
`decisions/` (section 11):

Built in C36 as C34 settled it: the warnings below, the default workflow
permission writes locked as `workflow.token_permissions`, the removals as
`credential.remove` and `access.remove` (`ask`), and `repo.delete` and
`webhook.write` still locked.

- **Would carry a warning:** `git.push`, since a pushed branch can change a
  workflow that runs on `push` with the repo's secrets; `workflow.dispatch`,
  `workflow.rerun` and `workflow.approve`, whose run gets the repo's secrets
  and a `GITHUB_TOKEN` (spar-09 §1.3); `bot.invoke`, since the bot acts with
  its own token and the repo's secrets; `deployment.create` and
  `environment.approve`, which release an environment's secrets to a run.
- **Would be locked by the rule:** the Actions default workflow permission
  writes, `actions/set-github-actions-default-workflow-permissions-repository`
  and `-organization`, which grant the workflow token more permissions. They
  sit in `repo.admin` (`deny`) through the `actions/permissions` category.
- **Locked, but the rule says not:** `repo.delete` (gate D24 adds it by
  name) and `webhook.write`, which hand out no credential or permission:
  `deny` with a loophole warning for the webhook, a standing feed of the
  repo's events to a URL outside scro. Also the removals inside locked rows:
  in `credential.write`, the key deletes, `apps/revoke-installation-access-token`,
  `apps/delete-token`, `apps/delete-authorization`, `apps/delete-installation`,
  `apps/suspend-installation`, `apps/check-token` and `credentials/revoke`;
  in `access.invite`, `repos/remove-collaborator`, `repos/delete-invitation`,
  `repos/decline-invitation-for-authenticated-user`, `orgs/cancel-invitation`,
  `apps/remove-repo-from-installation-for-authenticated-user` and the
  `copilot-spaces/remove-collaborator-*` pair. GitHub permissions hold no
  deny, so a removal cannot widen access, unlike IAM's `RemoveUserFromGroup`
  (inference).

## 7. Retry fingerprint

`scro.md` §13 item 14: the AWS fingerprint leaves out the idempotency-token
members and the per-attempt SDK headers.

- **Per-attempt headers.** botocore sets `amz-sdk-invocation-id` and
  `amz-sdk-request` on each attempt (`botocore/handlers.py`
  `add_retry_headers`). They are never declared (C5), so the call never
  carries them and `request_hash` never covers them.
- **Idempotency tokens.** botocore fills each member the model marks
  `idempotencyToken` with a fresh UUID on every call (`botocore/handlers.py`
  `generate_idempotent_uuid`, on `before-parameter-build`). Captured twice in
  one process, each call's token and per-attempt headers differed and every
  other byte matched, `user-agent` included (verified). In scope they sit in
  the JSON body (Bedrock `clientRequestToken`, `clientToken`; runtime
  `StartAsyncInvoke`; Secrets Manager `ClientRequestToken`; SSM `ClientToken`)
  or in the header `x-amz-client-token` (Bedrock
  `StartAutomatedReasoningPolicyBuildWorkflow`, S3 `RenameObject`). IAM and
  STS have none (verified).
- **`user-agent`.** Across processes it differs too: botocore lists the SDK
  features a call used, `m/…`, joined from a Python set
  (`botocore/useragent.py` `_build_feature_metadata`, in botocore 1.43.123
  and awscli's 1.43.62), whose order changes with each process's hash seed.
  Two runs of one `aws` command in 5c differed there and nowhere else but
  their tokens, so the digest leaves `user-agent` out (C82). The intent
  still shows it as a hint.
- **The digest.** A new `GateModule` member, `retryRequest`, gives the
  fingerprint its input: the call with every idempotency-token member removed
  from the body (JSON object member, form parameter) and the headers, without
  `user-agent`, and the body digest recomputed over the rest. The core's `requestFingerprint`
  (`gate/packages/core/src/approval.ts`) then hashes `agentId ‖
  HMAC-SHA-256(retry key, "cram/v1/aws-retry" ‖ LF ‖ credential_id ‖ LF ‖
  METHOD ‖ LF ‖ url ‖ LF ‖ headers ‖ LF ‖ digest)` under the retry key
  (C86). GitHub keeps `request_hash`. Built (C72,
  spar-12 §6.3): `awsRetryRequest` takes out each member the operation's
  model marks `idempotencyToken` that the readers parsed, at its location: a
  header one by its `locationName`, a body one from the parsed members, the
  body then the canonical JSON of the members that remain. No second parser
  runs and no name off the model matches. A call with no body token keeps
  `body_sha256`; every token in the pinned models sits at the top level of
  the input, in a header or a JSON body (`intent.test.ts`).
- **The retry key** (spar-13 §4). With the token taken out, or none in the
  body (`PutParameter`), an unkeyed digest is a hash of the secret member a
  reader of the store or the audit log could test guesses against. So the
  digest is an HMAC under the retry key, `HMAC-SHA-256(seam secret,
  "cram/v1/retry-key")` (`retryKey`, `apps/web/src/server/crypto.ts`), as
  the agent key is derived. It lives only in the environment, never in the
  database or the intent, and a restart with the same
  `SCRO_GATE_SEAM_SECRET` derives it again, so a retry still finds its
  approval; a new seam secret makes retries open new approvals. The intent
  signs no digest.
- **The body HMAC** (C84, C86; `proxy/docs/formats.md`, "Body HMAC"). The
  intent names the body by `request.bodyHmac`, HMAC-SHA-256 under the body
  key, derived from the seam secret as the retry key is, over the call's
  `body_sha256` in hex; the vault page's `recordChecks` compares it with the
  request record's `body_hmac`. The fingerprint itself is an HMAC under the
  retry key, since `request_hash` covers the plain `body_sha256`. The gate
  keeps no unkeyed hash of a body: not in an intent, a fingerprint or an
  audit row, and no body digest member (section 4). An approval whose intent still names the body by
  `request.bodySha256` expired at the deploy; the vault page refuses to
  begin one, `approval.finish` refuses it as `intent_changed`, and no retry
  joins it, since its fingerprint was unkeyed.
- **When it cannot.** A truncated or unparsable body keeps `body_sha256`, so
  a retry with another token opens another approval: fail closed, never a
  wider match.
- **The allow** still carries the real `request_hash` of the call it lets
  through, which the proxy recomputes over the bytes it sends.
- **A join moves the approval to the latest call** (C21, kept for AWS; spar
  §3 G10). The joining call has another token, so another `body_sha256`. On
  the join the gate moves the approval's request id to that call and rebuilds
  the intent's `request.bodyHmac` and `request.sentUrl` from it. The retry
  digest ties the two calls and is unchanged, so actions, targets and facts
  stay. The record the vault page reads is then always the latest call's, and
  a lost record heals on the next retry. P§10's eviction order (ask refusals
  last) stays. Today `ApprovalStore.joined`
  (`gate/apps/web/src/server/approvals/store.ts`) writes only `request_id`;
  the AWS join writes the rebuilt intent text in the same update, under the
  same `status = 'pending'` guard.
- **`approval.finish` after a join** (spar §3 G10, P§10 "The request id of
  an AWS approval"). Today `approvalBegin`
  (`gate/apps/web/src/server/vault/approval.ts`) puts the record's
  `requestId` and `intentText` in the model and keeps only `approvalId` and
  `nonce` in the ceremony (`ApprovalCeremony`). `approvalFinish` rebuilds the
  challenge from `record.intentText` as it reads it at finish, and
  `approveApproval` (`apps/web/src/server/approvals/approvals.ts`) audits
  `approved.intentText` beside the signature. A GitHub join leaves the text
  as it was, since the joining call has the same `request_hash`. An AWS join
  rewrites it, so a join between begin and finish would make finish check
  the assertion over a text the person never signed. That fails closed, as
  `assertion_refused`, but tells the person their passkey failed, and an
  agent that reruns its command every few seconds could keep any tap from
  landing. So the gate:
  1. keeps the intent text begin served and the approval's fingerprint in
     the ceremony data, beside the approval id and the nonce (server side,
     at most `ceremonyTtlMillis`, `apps/web/src/server/ceremonies.ts`);
  2. rebuilds finish's challenge from that text, never from the record's
     text at finish. The page signed begin's `signed.change` and checked
     the record of begin's `request_id` against it;
  3. approves only while the approval is pending and keeps begin's
     fingerprint, in the transaction that already guards the transition,
     and stores and audits the text begin
     served as the approved intent, so the audit row's signature verifies
     over the text beside it;
  4. refuses when the ceremony is gone, the approval left pending, or the
     assertion does not verify; and with `409 intent_changed` when another
     request joined since begin, so the approval holds another fingerprint
     (C226, C-tap-covers-shown-request). Nothing reaches `allow` on a text
     the person did not sign.

  Approving begin's text is safe because the two texts differ only in
  `request.bodyHmac`: the retry digest, and so the actions, targets and
  facts, is the same. And no AWS approval lets through the call it names:
  an ask never holds, so the call that goes out is a later retry, matched
  by the retry digest and classified again before the approval is consumed
  (`flow.ts` `consumeApproved`). The signed body digest names a call the
  person checked, begin's as well as the latest. A retry of the same request
  keeps the fingerprint and costs no tap. A request with a fingerprint of
  its own that joins refuses finish, and the page begins again: the tap
  covers only the request the page showed (section 11, PM question 2).

## 8. Read-through fetches the gate needs

Every lookup but the account check runs inside an authorize call, through the
read-through fetch (`proxy/docs/seam.md` §2), with the credential the call
would use. The account check runs from the policy page, which `seam.md` §2
allows without a call (spar §2 row 7), for a proposed first account when it is
created, drafted and signed (C-aws-initial-map-proposal), and inside an
authorize call whose credential stamp it has not read (C85, section 6). None returns a secret. Lookups happen
only when classifying or rendering an `ask`, never for an `allow`.

| Lookup | Operation, protocol, request | Why | On failure |
|---|---|---|---|
| removed document | IAM `GetPolicy` then `GetPolicyVersion`; `GetRolePolicy`, `GetUserPolicy`, `GetGroupPolicy`. Query `POST https://iam.amazonaws.com/`, body `Action=GetPolicyVersion&Version=2010-05-08&PolicyArn=…&VersionId=…` | `iam.policy_revoke` is locked when the removed document holds a `Deny`; the approval shows it | the action is locked: unread is treated as a deny removed |
| passed role | IAM `GetRole`, `ListAttachedRolePolicies`, `ListRolePolicies`. Query `POST`, `Action=GetRole&Version=2010-05-08&RoleName=…` | show the role's trust policy and policy names before the person lets a service assume it | deny as unreviewable, as the GitHub flow denies an `ask` it cannot show; a role ARN in another or an unknown account fails without a fetch, since `GetRole` reads only the credential's account (spar-13 §3.1) |
| bucket policy | S3 `GetBucketPolicy`. rest-xml `GET https://s3.{r}.amazonaws.com/{bucket}?policy`; `404` with code `NoSuchBucketPolicy` means none | diff for `bucket.policy_write` | deny as unreviewable |
| ACL | S3 `GetBucketAcl`, `GetObjectAcl`. `GET …/{bucket}?acl`, `GET …/{bucket}/{key}?acl` | diff for `bucket.acl_write` | deny as unreviewable |
| bucket owner | S3 `GetBucketAcl`, as above, with the credential's account as the expected owner | whether a grant may cover an `object.read`, `object.put` or `object.delete` that is the call's one ask and names no expected owner (C-aws-s3-upload-grants) | the call asks, without a grant |
| ownership controls | S3 `GetBucketOwnershipControls`. `GET …/{bucket}?ownershipControls` (`requestUri` verified at 1.42.63); `404` with code `OwnershipControlsNotFoundError` means none (inference: the model names no error; the code is Moto's mock of S3, unchecked against AWS until the live smoke) | current ownership for `PutBucketOwnershipControls` and `DeleteBucketOwnershipControls` under `bucket.acl_write` | deny as unreviewable |
| public access block | S3 `GetPublicAccessBlock`. `GET …/{bucket}?publicAccessBlock`; `404` with code `NoSuchPublicAccessBlockConfiguration` means none | which flags a write turns off | deny as unreviewable |
| secret resource policy | Secrets Manager `GetResourcePolicy`. `POST https://secretsmanager.{r}.amazonaws.com/`, `x-amz-target: secretsmanager.GetResourcePolicy`, `{"SecretId": "…"}` | diff for `secret.policy_write`, but beside a `CreateSecret`, whose secret has no policy yet; it returns the policy, not the value | deny as unreviewable |
| invocation logging | Bedrock `GetModelInvocationLoggingConfiguration`. rest-json `GET https://bedrock.{r}.amazonaws.com/logging/modelinvocations` | where prompts go now, for `bedrock.logging_write` on `PutModelInvocationLoggingConfiguration` and `DeleteModelInvocationLoggingConfiguration`, the two operations that change it | deny as unreviewable |
| account | STS `GetCallerIdentity`. Query `POST https://sts.{r}.amazonaws.com/`, `Action=GetCallerIdentity&Version=2011-06-15` | when the person maps a credential to an account on the policy page, check the key belongs to it; in an authorize call, check a key pair sealed again (C85), in the call's region | the policy page refuses the mapping. The authorize call denies a verified mismatch and leaves an unverified candidate unmapped. |

- **Never fetched:** any data read, any locked operation, any write. The
  fetch shape lists exactly the operations above.
- **S3 lookups name the bucket's expected owner** (spar-13 §3.2, C80): the
  fetch's `expected_bucket_owner` is the account the request names as owner,
  else the credential's mapped account, which the proxy process sends signed
  as `x-amz-expected-bucket-owner`. S3 answers `403 AccessDenied` for a
  bucket another account owns, a failed lookup, so an approval never shows
  another account's bucket as this one's. A credential the map names no
  account for sends no S3 lookup: the lookup fails.
- **S3 lookups are path style**, `https://s3.{r}.amazonaws.com/{bucket}…`, with
  `{r}` the authorize call's `signing.region`. The preset `aws` puts `s3.{r}`
  on every AWS credential but a `{b}.s3.{r}` host only on the buckets the
  person lists, so a virtual-hosted lookup for another bucket is refused
  (`proxy/internal/presets/aws.go`; path style as C61).
- **"None" is read from the error code, never the status.** The proxy relays
  the upstream status and XML error body inside the fetch's 200 envelope. A
  `404` reads as "none" only when its `<Code>` is the one the row names;
  `NoSuchBucket` is also a `404`, and it and every other code are a failed
  lookup. `seam.md` §2 treats any status but 200 as failed; step 9 adds this
  AWS exception there.
- **IAM and S3 answers are XML.** The module parses them with its own strict
  XML reader: no DTD, no entity but the five predefined, bounds on depth and
  size, and fuzz vectors. It reads hostile input, the agent's S3
  configuration bodies, so a general dependency would add surface (spar §3
  G18). Anything else is a failed lookup.
- **The key needs the read permissions.** The person's IAM policy on the
  stored key must allow these reads, or every ask that needs one is denied; for
  the bucket owner check, it gets no grant instead.
  Setup lists them.
- **A failed lookup denies**, as for GitHub, and is not retried inside one
  authorize call (`seam.md` §2; spar §3 G16). It never turns a decision into
  `allow`. The bucket owner check is the exception: when it fails, the call
  asks without a grant, and the re-check at the retry leaves it out.

## 9. What the gate takes from the proxy

P§10 answers this section's first draft item by item, and spar §2 settles the
conflicts. The gate's side, by the `seam.md` section each lands in:

**§1 Authorize call**

1. The body as today, `body_b64` with the first 64 KiB, `body_truncated` and
   `body_sha256`: adopted (P§10 item 1). No query string on query and json
   hosts (P§4), so every parameter sits in the body.
2. `x-amz-target` declared, signed and covered by `request_hash`, label kept
   (C5, C10): adopted (P§10 item 2).
3. `signing`: the proxy's shape, `{"service", "region", "service_model"}`,
   always present and `null` off AWS (P§10 item 3; spar §2 row 1). Section 3
   step 1 classifies by `service_model`.
4. The declared headers: P§10's rule, not a hand list (spar §2 row 3). The
   names and the prefix `x-amz-meta-*` are `proxy/docs/testdata/aws_headers.json`,
   which the gate's model script writes at its pin (P§13). `x-amz-trailer` and
   `x-amz-decoded-content-length` are not declared, since the proxy refuses
   `aws-chunked` (P§5; spar §2 row 2). `x-amz-bucket-object-lock-token` is
   out of the set: it is a token from AWS Support, and the record would
   serve it to anyone with the request id (spar §1 item 13). Adopted
   (P§10 item 4): the rule leaves out the header members on the gate's
   secret-member list (section 3), never by the `sensitive` flag.
5. Refuse, not strip, an undeclared `x-amz-*`, `x-amzn-*` or `smithy-protocol*`
   header (with `x-amz-user-agent` and `x-amzn-trace-id` dropped as SDK
   metadata), and refuse `smithy-protocol`, `x-amz-target` off `json`, CBOR
   `Accept` on any AWS row, CBOR `Content-Type` off S3, and non-`/` RPC paths:
   adopted (P§10 item 5; spar §3 G15). SSE-C and MFA delete are unsupported,
   since their headers carry secrets the record would serve (spar §3 G14):
   `secret-members.ts` lists them, so they stay undeclared and refused.
6. The deny check: the proxy's byte templates, with codes paired to the
   protocol (P§10 item 6; spar §2 rows 5 and 6). Section 5 conforms.
7. Query authentication refused by the proxy: adopted (P§10 item 7).
8. New: the proxy refuses `content-encoding` on every table host but S3
   (spar §1 item 3). The gate's readers refuse it too (section 3).
9. `pending_approval`, required on every deny, GitHub's included (section
   5): adopted as P§10 names it.

**§2 Read-through fetch**

10. The fetch signs `sigv4`: adopted (P§9).
11. Fetch shapes, exactly the lookups of section 8: adopted, plus
    `ownershipControls` among the S3 subresources, which P§9's floor already
    allows (spar §2 row 7).
12. The envelope carries `x_amz_target`; the proxy derives the content type
    from the row (P§10 item 10; spar §2 row 4).
13. Every AWS fetch budgeted and audited: adopted (P§9, `fetch.call`).

**§5 Relay and the request record**

14. The record keeps `signing` and the declared headers, and the page checks
    `request.signing`: adopted (P§12).
15. Render model version 1 unchanged; the AWS vectors join
    `proxy/docs/testdata/render-model.json`, written by
    `gate/apps/web/scripts/render-model-vectors.ts`.
16. The vault page's refusal when a record is gone,
    `proxy/internal/admin/assets/app.js` `ceremonyChecks`, says "let the
    agent retry, which opens a new approval". Under section 7 a retry joins
    the approval and brings it a fresh record (spar §2 row 8). P§10 rewrites
    it in proxy step 2: "let the agent run the request again: the approval
    then names the new request, and this page can check it".

**Outside `seam.md`**

17. The sigv4 host table holds exactly section 1's hosts, and a table host
    carries the gate `aws` (P§3). Vectors shared as `sigv4_hosts.json`.
18. The preset `aws` with the placeholder key pair and setup lines (P§6, P§7).
19. The encoded `/` on rest-json hosts (spar §1 item 12): the gate decodes it
    inside a label (section 3); the proxy lets `%2F` through inside one
    segment on the two rest-json rows, amending proxy D16 there (P§4).
20. The `aws:CalledVia` deny in `proxy/docs/deploy.md` (section 3): P§6
    writes it, as an inference.
21. Dropped: the first draft's item 17, an S3 signer for the `aws-chunked`
    trailer. The proxy refuses `aws-chunked` (P§5).
22. `proxy/docs/testdata/aws_floor.json`, the mint guard markers and the
    never-fetch operations, written by the gate's model script (section 3,
    "Secret members"; P§8, P§9).

## 10. Build plan

### 5b, gate side

Each step lands on `main` with `bun run check` green. Sizes are estimates,
not measured. "Gated by" names the item of spar §4 that must be settled
before the step starts.

1. **Models and upkeep: built** (C37). `generate-aws-models.ts`, `models.gen.ts`,
   `aws_headers.json`, `aws_floor.json`, `secret-members.ts`, `decisions.test.ts` with the
   permission-management and secret-member rules, the PassRole member table
   and its two tests. Done when regenerating at the pin is byte-identical and
   the tests fail on a planted new operation, a planted `sensitive` member and
   a planted permission-management operation outside a policy row.
   Gated by spar §4 item 5 (the test rule and the list: section 3, "Secret
   members").
2. **Core seams.** `GateModule` gains `holdMillis` and `retryRequest`; the
   authorize decoder accepts the nullable `signing` with `service_model` and
   the declared headers; the flow answers an ask at once when `holdMillis` is
   0, sends `pending_approval` on every deny path, GitHub's included, and on
   a join moves the request id and rebuilds `request.bodyHmac` (C86);
   `approval.finish` verifies against the intent text begin served (section
   7). Done when every GitHub test passes with `pending_approval` added, a
   fake module's ask returns its refusal without a hold, then rides its
   approval on a retry with another token, and a join between begin and
   finish still approves the text the person signed. Lands with proxy step 2
   in one commit (P§14, C10). Gated by spar §4 item 2: G2, G9 and G10 are
   settled in sections 1, 5 and 7; P6, P7, P8 and P10 are adopted in section
   9; P§10 names `pending_approval`. Built, gate side (C45): the fake module's
   tests are `gate/apps/web/src/server/authorize/ask-refusal.test.ts`.
3. **Protocol readers.** Form, JSON, rest-json route matching with label
   decoding, the S3 matcher, the strict XML reader. Done when the hostile
   cases of section 3 each give their `Unclassified` code. Gated by spar §4
   item 1 (section 3, "Parser spec" and "S3 operation matcher") and, for
   the `%2F` label cases end to end, item 3 (settled in P§4). Built (C53):
   `packages/core/src/aws/read/` `readAwsCall`, tested on captures from
   `scripts/capture-aws-requests.py` (`src/aws/aws-requests.fixture.json`).
4. **Classifier and action table.** With ARN parsing, the Bedrock S3 reads,
   the rows of section 2. Done when every action has a test on a captured
   botocore request, and every operation of the pinned models classifies to
   one action or `Unclassified` with a reason. Gated by spar §4 item 6 (the
   Bedrock S3 decision, the cross-account scope, the rows of spar items 7 to
   10: sections 2 and 3). Built (C56): `packages/core/src/aws/classify/`
   `classifyAwsCall`, tested on 40 more captures and on every operation of
   the pinned models; section 3, "What the classifier returns".
5. **Refusal bodies.** `aws/answers.ts` and its vectors. Done when the
   vectors match botocore's parse, rechecked by hand at each botocore bump
   with `gate/apps/web/scripts/check-aws-refusals.py` (section 5, "Never
   retried", has the run line), and every entry of `aws_denies.json` passes,
   the quote and the over-long message included. Built (C48):
   `gate/apps/web/src/server/aws/answers.ts` and `answers.test.ts`.
6. **Policy.** Rule scope with ARN patterns and the resource's account, the
   S3 owner rule, conditions, default policy, credential map, grants,
   re-check, standing deny key, the effective diff, the grant widths and
   caps, and `ActionMeta.loophole` with its policy page and vault page lines
   (section 6). Done when the generic evaluator runs the AWS rules with no
   GitHub type in its path, a rule allowing `ssm.run` by document and
   instance matches only those, and every action with a warning shows it on
   both pages. Spar §4 item 7's product answers are C31. Built, policy side
   (C68): `packages/core/src/aws/` `policy.ts`, `grant.ts`, `recheck.ts` and
   `policy-diff.ts`, tested on captured requests; section 6, "Built in 5b
   step 6". The pages read the warnings through the generic helpers
   (`loopholesOf`, `apps/web/src/lib/policy-view.ts` `ruleLoopholesWith`,
   `actionLoopholeWith`, `loopholeContext`, `grantLoopholeContext`); the
   pages keyed by gate are step 7, the presenter step 8, the credential
   map's `GetCallerIdentity` check and `iam.policy_revoke`'s lock step 9, and
   the module's `classify` passing `callAccount` and `awsCallActions` step 10.
7. **Per-gate stores and UI.** The policy, approval and grant stores, the
   agent API and the UI keyed by gate (C12 left them on GitHub's types until
   the second gate). Done when a GitHub and an AWS approval sit in one queue
   and each signs on the vault page. The largest step (estimate). Built
   (C74): migration `0023_gate_keys` keys approvals, grants, drafts,
   proposals and policy versions by gate, each gate numbering its own
   versions; the stores are `make…Store(gate, …)` in
   `apps/web/src/server/approvals/` and `policy/`; `ServedGate` gains
   `policies`, `proposals`, `pages` and `policyPages`, and
   `server/gate-registry.ts` `Gates` serves them to the queue, the approval,
   policy, proposals and activity pages, the vault page and the agent API
   (`?gate=` on `/v1/agent/policy`, `gate` in a proposal's body). The AWS
   gate's are `server/aws/pages.ts` (`awsStores`, `awsApprovalPages`,
   `awsPolicyPages`) and its edits `packages/core/src/aws/proposal.ts`;
   tested with the test gate `apps/web/test/aws-gate.ts` in
   `src/server/two-gates.test.ts`. An AWS policy change names its gate; the
   policy page edits the AWS policy as JSON (`AwsPolicyPanel`).
8. **Intent and presenter.** Documents, findings, the loophole warnings a
   finding triggers, `user-agent`, redaction by the secret-member list, the
   retry digest, the `keyPrefix` grant choice. Done when the AWS render
   model vectors pass both validators. Built (C72): `packages/core/src/aws/`
   `intent.ts` and `present.ts`, tested in `intent.test.ts`; the `aws-approval-*`
   cases of `proxy/docs/testdata/render-model.json`; section 4, "Built in 5b
   step 8". Also `awsRetryRequest`, the evaluator's `ask` floor for a delete
   that bypasses governance retention, and its refused grant. The approval
   begin and finish routes keyed by gate are step 7, which calls
   `awsPresenter`, `awsGrantOffer`, `awsApprovalContext`, `parseAwsIntent`
   and `awsAskedAction` with `checkedAwsGrant`.
9. **Resolver.** The section 8 lookups over the read-through fetch, once the
   proxy's fetch shapes land (proxy step 5). Done when each failed lookup
   yields its decision. Adds to `seam.md` §2 the AWS exception for a `404`
   read as "none" by its error code (section 8). Built (C75):
   `packages/core/src/aws/lookup.ts` `classifyAwsWithLookups`, the module's
   `classify`, over `AwsResolver`, which is `AwsGateTypes.lookups`; the live
   resolver `apps/web/src/server/aws/read-through.ts` (`withAwsLookups`);
   the AWS lists in `deploy/proxy-gate.env.example`; tested in
   `lookup.test.ts`, `aws/read-through.test.ts` through
   `test/fake-aws-proxy.ts`, and `aws/lookups-flow.test.ts` through the test
   gate. Where section 8 left a gap:
   - **Only on an `ask`.** The classifier evaluates the call and looks up
     only the actions the policy asks about in a call it asks about, with
     the call's one candidate. An `allow` rule decides at most `ask` for
     `iam.policy_revoke`, since its lock waits on a lookup an `allow` never
     runs.
   - **The lock.** A revoke whose removed document holds anything but
     `Allow` statements under an exact `Statement`, or was not read,
     classifies as `iam.policy_grant`, the locked row for granting more
     permissions. `DeletePolicy` and the detaches read the default version
     (`GetPolicy`, then `GetPolicyVersion`).
   - **What each feeds.** The looked-up documents sit on each action
     (`AwsCallAction.lookup`) and in the intent as `lookup:{action
     index}:{key}`; the re-check compares them, so a bucket policy, ACL,
     role or configuration that changed after the approval denies the
     retry as changed. "None" is a text document. A failed lookup is a deny
     message the intent gathers as unreviewable; it names the permission the
     key needs.
   - **No lookup** for `bucket.acl_write` beside an object write or
     `CreateBucket` (the ACL is the new object's), and none for
     `ssm.policy_write`, which section 8 names no lookup for. `PutObjectAcl`
     with a `versionId` fails, since the fetch takes no `versionId`. A role's
     policy lists read one page of 1000; a longer one fails.
   - **The account check** runs when the policy page stores a draft: each
     credential map entry the policy in force does not hold is checked with
     `GetCallerIdentity` at `sts.{r}`, `{r}` the region the person names for
     it on the page, since the gate does not know a credential's regions
     (`awsCredentialMapIssue`, `PolicyPages.checkDraft`).
10. **Wiring and CE.** `aws/gate.ts` as a `ServedGate`, the `gates.ts` entry,
    `docs/ARCHITECTURE.md` "Gate modules", the glossary, `agent_docs/`, and a
    C entry per decision, among them the one that puts the runtime in the
    gate and supersedes proxy D144 for Bedrock (spar §2 row 13). Gated by
    spar §4 item 7: open question 1 (the cadence), due by the end of 5b.
    Built (C76, C77): `apps/web/src/server/aws/gate.ts` `awsGate`, in
    `gates.ts`'s `gates` and `servedGates`; the test gate
    `apps/web/test/aws-gate.ts` is it with its lookups on `testAws`; tested
    in `apps/web/src/server/aws/gate.test.ts` and `server/gates.test.ts`,
    and by the AWS steps of `apps/web/browser/axe.browser.ts` and
    `phone.browser.ts` (the AWS policy page, an
    AWS approval, an AWS proposal). Where this step left a gap:
    - **An approval the vault page cannot show** is denied at authorize: the
      flow checks the render model `approval.begin` would serve before it
      opens an approval, on every gate, so a 1000-key `DeleteObjects`
      (intent under 192 KiB, model over 256 KiB) gets an `AccessDenied`
      naming the bound instead of an approval that expires unopened.
    - **Deny messages**: `aws/answers.ts` `awsPolicyDenyMessage`,
      `awsUnclassifiedMessage` and `awsActionText`; a revoke made
      `iam.policy_grant` says whether its removed document holds a `Deny`
      or could not be read.
    - **The CLI** stays GitHub's for `scro can` and `whoami`'s version
      (C74). `scro policy show`, `actions` and `propose` take `--gate aws`
      (C-agent-gate-option). `scro approvals` and `scro wait` read AWS
      approvals. The `scro` skill says so.
11. **Credential sources the intake leaves behind.** `scro import` seals the
    `aws_access_key_id` and `aws_secret_access_key` pairs of `~/.aws` and
    skips a profile with `aws_session_token`, `credential_process` or an
    `sso_` key (`gate/apps/cli/src/intake/sources/aws.ts` `isSkipKey`). Each
    source below still gives AWS credentials to any process that reads it,
    and an agent that reaches AWS without the proxy, or through a host
    outside the sigv4 host table, uses them unasked. `scro import` finds
    each, lists it with its path or profile, and tells the person to remove
    it; it deletes nothing, and its exit status stays C26's. botocore's
    resolver order is `create_credential_resolver` in
    `botocore/credentials.py`: the environment, assume-role profiles, then
    per profile (`ProfileProviderBuilder.providers`) web identity, SSO, the
    credentials file, login, `credential_process` and the config file, then
    the legacy files, the container and instance metadata (verified at the
    pin):
    - **SSO.** A profile with `sso_session` or `sso_start_url`, its
      `[sso-session …]` section, and the token cache `~/.aws/sso/cache`
      (`SSOProvider._SSO_TOKEN_CACHE_DIR` in `botocore/credentials.py`,
      `SSOTokenProvider._SSO_TOKEN_CACHE_DIR` in `botocore/tokens.py`).
      `SSOCredentialFetcher` trades the cached token for role credentials
      with `sso` `GetRoleCredentials`, which is unsigned (`authtype: none`),
      carries the token in `x-amz-sso_bearer_token`, and goes to
      `portal.sso.{Region}.amazonaws.com`, a host outside the table (the sso
      model and its endpoint rule set, verified).
    - **Login.** A profile with `login_session` (`LoginProvider`) and its
      cache `~/.aws/login/cache`, or `AWS_LOGIN_CACHE_DIRECTORY`
      (`botocore/utils.py` `get_login_token_cache_directory`).
    - **`credential_process`** in any profile (`ProcessProvider`): a command
      that prints credentials.
    - **Assume-role profiles** (`AssumeRoleProvider`): `role_arn` with
      `credential_source`, or with a `source_profile` that is not one scro
      sealed; and `web_identity_token_file`, or `AWS_WEB_IDENTITY_TOKEN_FILE`
      (`AssumeRoleWithWebIdentityProvider`). A chain from a sealed profile
      signs with the placeholder, so it needs no warning.
    - **Temporary keys.** A profile with `aws_session_token`: the vault takes
      `AKIA` keys only (C31), so the key stays on disk.
    - **Cached role credentials.** botocore's resolver caches them in memory
      (`create_credential_resolver` defaults `cache` to `{}`), and
      `JSONFileCache.CACHE_DIR` is `~/.aws/boto/cache` (`botocore/utils.py`).
      The AWS CLI's `~/.aws/cli/cache` is unverified: it is awscli's, not
      botocore's.
    - **Legacy files.** `AWS_CREDENTIAL_FILE` (`OriginalEC2Provider`),
      `~/.boto` and `/etc/boto.cfg` (`BotoProvider.DEFAULT_CONFIG_FILENAMES`).
    - **The environment** of `scro import` itself: `AWS_ACCESS_KEY_ID`,
      `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` or `AWS_SECURITY_TOKEN`
      (`EnvProvider`), and `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` or
      `_FULL_URI` (`ContainerProvider`). Instance metadata
      (`InstanceMetadataProvider`) is the node's role and no file, so
      `scro import` cannot list it.

    Done when a fixture home with each source lists every one, and a home
    with only sealed pairs lists none. Built (C54): `sources/aws.ts`
    `leftBehindAws` lists each under "Left behind" by path, profile or
    variable name, never a value; tests in `flow.test.ts` and
    `sources.test.ts`. It also lists `AWS_LOGIN_CACHE_DIRECTORY`,
    `BOTO_CONFIG` (`BotoProvider.BOTO_CONFIG_ENV`). `~/.aws/cli/cache` is
    listed, marked unverified. `scro import` reads the files
    `AWS_SHARED_CREDENTIALS_FILE` and `AWS_CONFIG_FILE` name, as botocore
    resolves them (C60); it lists the `~/.aws` file they replace when that
    file holds credential keys, and a relative or `~user` value.

Spar §4 item 4 (the mint guard's markers in both forms) gates proxy step 4
only. P1, P3 and P4 are the proxy PM's to raise.

### 5c, the joint e2e: the gate's part

Real boto3 and the AWS CLI (pip `awscli`, which runs botocore) through the
test build of the proxy process and a real gate process, to fake AWS
endpoints through `SCRO_PROXY_TEST_UPSTREAM`, which check the proxy's
signature. Never a real credential. Scenarios:

1. `iam list-roles`, `bedrock list-foundation-models` and `s3 ls`: `allow`,
   one authorize call, upstream reached.
2. `sts assume-role` and `iam create-access-key`: locked, `AccessDenied`, one
   attempt, upstream never reached, under legacy and standard retry modes.
3. `bedrock create-model-customization-job` with a `roleArn`: an ask refusal
   naming `bedrock.job_create` and `iam.pass_role`, one attempt; the software
   passkey approves it on the vault page; the same command again goes out
   with a fresh `clientRequestToken`, matches by the retry digest, and is
   allowed once. A third run asks again. A run between the first and the
   approval joins and moves the record.
4. `secretsmanager get-secret-value` and `ssm get-parameter`: ask; the
   refusal names the secret; the value reaches the client only after
   approval, and never the gate audit log.
5. `s3api put-bucket-policy`: ask with the current policy looked up through
   the fetch; a failed lookup denies.
6. An operation the pin does not name (a fake model entry in the client) and
   a presigned URL: deny.
7. The S3 copy case: `s3api copy-object` carries `x-amz-copy-source` through
   and classifies as `object.read` plus `object.put`; `s3api delete-object`
   still asks under a grant for puts.
8. `bedrock-runtime converse` with a document block's `s3Location`: ask as
   `object.read`; the same call without one: `allow`. The gate round trip per
   call is measured here (section 1).
9. `ssm send-command`: denied by default; allowed under a signed rule that
   names its document and instance, and denied for another instance.

**Built** (C82): `gate/e2e/src/aws.test.ts`, one stack with the fake AWS of
the proxy side (C78) beside the fake GitHub, its scenarios listed in
`gate/agent_docs/e2e.md` "AWS". Items 1 to 9 are its scenarios 1 to 9; the
proxy side's checks (P§13) are scenario 8 (a `Converse` by inference profile
ARN), 10 (the bidirectional stream route), 11 (a locked vault), 12
(`aws-chunked`), scenario 3 (the vault page checks the record of the retry
that joined) and 13 (no key, signature or header value in a log or the
clients' output). Where the plan left a gap: the fake AWS's key pair is
sealed through the intake, the clients run with the setup lines `scro import`
printed and the config file `scro setup aws` wrote, and item 7's grant needs
`--expected-bucket-owner` and the credential's account mapped in a signed
AWS policy (section 6, "Grants"). The run found two gate bugs, fixed in C82:
the retry digest kept `user-agent`, so no retry from a new `aws` process
matched its approval (section 7), and the ask refusal named only the first
action that asks. It also found that a SigV2 presigned URL passed the proxy
process's query authentication check (P§4); C81 closed that.

Runtime: the AWS file takes 30 to 60 s on a 2-vCPU machine, its stack start
included, beside the five files before it. It runs in `seam-e2e.yml` under
its path rule, which installs uv for the fake AWS.

## 11. Open questions

### For David

1. **Model upkeep cadence** (G3, the cadence). Answered by C34: option B,
   a weekly scheduled job. The options were spar's.
   - A. By hand when an agent hits an unknown operation: no cost, but stale
     until someone hits it.
   - B. A scheduled job that opens the diff: billed minutes (unmeasured), and
     new operations surface within days.

### For the PMs

New design choices in this revision, each this doc's position until the PMs
settle it:

2. **`approval.finish` after a join** (section 7). Settled: finish approves
   the intent text `approval.begin` served while the approval keeps begin's
   fingerprint. A retry costs no tap; a join by another request refuses
   finish, and the page begins again (C-tap-covers-shown-request).
3. **How a loophole warning is declared and shown** (section 6): an optional
   `ActionMeta.loophole`, a signed fact on an approval whose finding
   triggers it, and an unsigned `danger` context line in the policy
   ceremony. A signed member of the policy view would need a render model
   change.
4. **ACL and public access writes.** C31 names bucket and secret policy
   writes. This doc gives `bucket.acl_write` and `bucket.public_access_write`
   the same treatment, `ask` with a finding and the loophole warning, and
   `ssm.policy_write` the warning when it names `All` or another account.
5. **Grant caps and the prefix level** (section 6). The original caps followed
   GitHub's 60 minutes with 20 or 50 uses; `bedrock.invoke` now carries
   480 min / 50,000 uses with tighter per-width caps (`C-inference-grant-caps`),
   and widened `bedrock.async_invoke` widths cap at 15 min / 10 uses.
   `keyPrefix` offers one level, the key's parent; deeper or shallower levels
   would each need their own width, since widths are distinct within an offer
   (`vault-relay.md` §5).
6. **Removals inside locked AWS rows.** Under `gate/AGENTS.md` "Locking an
   action", the deletes and deactivations in `iam.credential_write` and the
   provider deletes in `iam.federation_write` hand out nothing, so the rule
   would make them `deny` or `ask`. They stay locked here, as written before
   the rule.
7. **The GitHub gate's findings** (section 6, "The GitHub gate under the
   same rule"): which to change, each with a decision in `decisions/`.
8. **The proxy half** (P§8, P§9, the proxy PM's). This doc moves
   `GetAccessToken` and `CreateActivation` into `ssm.credential_mint` and
   drops `TokenValue` from the mint guard markers, so an allowed session
   gets its token. P§8 still lists `TokenValue` and names `ssm.session` as
   the locked row; P§9 lists `GetAccessToken` under `ssm.session`.

## Unverified

- That `user-agent` is stable across separate CLI runs, not only within one
  process; scenario 3 of 5c checks it.
- Other SDKs' retry modes and whether the JS SDK sends `x-amz-user-agent`.
- `ListVirtualMFADevices` returns seeds in practice: its shape is marked
  `sensitive`, so it goes on one of the two lists of section 3; it stays
  `read` on the not-secret list unless a source shows it returns seeds.
- How AWS's servers read a repeated, case-variant or unknown parameter, and
  whether S3 routes on an empty `uploadId` or ignores `x-id`. The readers do
  not depend on the answer.
