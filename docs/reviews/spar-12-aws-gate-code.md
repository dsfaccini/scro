# spar-12: the gate's AWS code, 5b steps 1–5

Reviewed at `origin/main` `b2faba3`:

- `gate/packages/core/src/aws/`: the models and their generator, `actions.ts`, `operation-actions.ts`, `secret-members.ts`, `passed-roles.ts`, `read/` (`readAwsCall`, C53) and `classify/` (`classifyAwsCall`, C56);
- `gate/apps/web/src/server/aws/answers.ts` (C48);
- the core seams of C45 (`988ccab`): `holdMillis`, `retryRequest` and `callFingerprint`, `pending_approval`, and `approval.finish` with `sameButBodySha256`.

The design is `gate/docs/design/aws-gate.md`; spar-11 is `docs/reviews/spar-11-aws.md`.

"Verified" means one of these, done this session:

- run in a scratch extract of `b2faba3` (`git archive`, then `bun install --frozen-lockfile`). The AWS suites pass there. Probes are vitest files that call `classifyAwsCall` and `readAwsCall` on crafted calls built with `read/test-call.ts`;
- read in the code;
- read in botocore 1.43.123's models, in the spar-11 scratch venv.

"Inference" marks claims not checked. No request reached AWS. The probes are not committed. Each finding names its input, so it can be rerun.

## 1. Fail-open paths

1. **An `InvokeModel` body names an S3 object through JSON escapes, and the call allows.**
   - **Verified:** `mayNameS3Object` in `classify/index.ts` searches the raw bytes for `s3://` or `s3Location`.
   - **Verified:** this body to `/model/amazon.nova-pro-v1:0/invoke` classifies as `bedrock.invoke` alone, with no `object.read` and no finding:

     ```
     {"messages":[{"role":"user","content":[{"image":{"format":"png","source":{"s3Location":{"uri":"s3:\/\/other\/x.png"}}}}]}]}
     ```

     So does a key spelled `"s3Location"`. The same body unescaped gets `object.read` and `body-may-name-s3-object`.
   - **Verified:** `bedrock.invoke` is `allow` in `actions.ts`.
   - **Verified by reading:** the same search covers `InvokeModelWithResponseStream` and the base64 `input.invokeModel.body` of `CountTokens`.
   - **Inference:** that Nova's `InvokeModel` schema takes `s3Location`. G§3 assumes it.
   - **Verified:** two other places hold an `s3Location` that nothing searches, because an `AwsDocument` is never walked:
     - `Converse`'s `additionalModelRequestFields`, which classifies as `bedrock.invoke` alone;
     - `StartAsyncInvoke`'s `modelInput`, which classifies as `bedrock.async_invoke` with no `object.read`.
   - **Inference:** whether a model reads S3 from either one.
   - **Fix:** read the blob as strict JSON (`parseStrictJson`) and walk it, documents included. A key that `fold`s to `s3location`, or a string whose `fold` starts with `s3://`, adds `object.read`. A blob that does not parse adds `object.read` with no target, as a cut body already does.

2. **Object Lock set at write is classified as `object.put` alone.**
   - **Verified:** `PutObjectRetention` and `PutObjectLegalHold` are `object.delete` (`operation-actions.ts`; G§2 says "retention and legal hold decide when an object can be deleted").
   - **Verified:** `PutObject` with `x-amz-object-lock-mode: COMPLIANCE` and `x-amz-object-lock-retain-until-date: 2099-01-01T00:00:00Z` classifies as `object.put` alone. So does `CreateMultipartUpload` with `x-amz-object-lock-legal-hold: ON`.
   - **Verified:** `CopyObject` carries the same headers, from the S3 model's header members.
   - **Inference, from AWS's Object Lock docs, not checked:** compliance mode keeps the version from deletion by anyone until the date.
   - **Fix:** add `object.delete` beside `object.put` when `ObjectLockMode`, `ObjectLockRetainUntilDate` or `ObjectLockLegalHoldStatus` is present, as the classifier already does for ACL headers.

3. **An SSM reference path in another case reads as a parameter.**
   - **Verified:**
     - `GetParameter` with `/AWS/Reference/SecretsManager/prod/db` gives `parameter.read`, not `secret.read`;
     - `GetParametersByPath` with `/AWS/reference/secretsmanager` is not refused;
     - the lower-case path and the ARN form both give `secret.read`.
   - **Inference:** whether SSM matches the prefix in any case. The gate cannot know, so it should take the wider reading.
   - **Fix:** compare `fold(name)` with the prefix, in both the `secret.read` split and the `reference-path` refusal.

4. **Instances picked by tag carry no instance target.**
   - **Verified:** `SendCommand` by `Targets: [{Key: "tag:Env", Values: ["prod"]}]` gives `ssm.run` with only a document target.
   - **Verified:** `Targets` is a member of 11 SSM operations, including `CreateAssociation`, `UpdateAssociation`, `StartAutomationExecution`, `RegisterTaskWithMaintenanceWindow`, `RegisterTargetWithMaintenanceWindow` and `StartAccessRequest`.
   - A rule scoped to `instance=i-dev*` then meets an action with no instance. Whether it matches is the evaluator's call (step 6). The classifier gives it nothing to go on.
   - **Fix:** follow `BatchGetSecretValue`'s `Filters`: a request with `Targets` names `instance=*`, so only a rule whose instance condition is `*` matches.

5. **A delete that bypasses governance retention looks like any delete.**
   - **Verified:** `DeleteObject` of `?versionId=v1` with `x-amz-bypass-governance-retention: true` gives `object.delete` with no fact or finding.
   - `operation-actions.ts` `permissionManagementOutsidePolicyRows` names the header and reasons that it "grants no principal anything". That is true, but a grant for `object.delete` under `tmp/*` then also destroys locked versions.
   - **Fix:** a fact or finding `bypasses-governance` on `DeleteObject`, `DeleteObjects` and `PutObjectRetention` when the member is `true`.

6. **A policy statement key in another case hides its principal.**
   - **Verified:** a `PutBucketPolicy` body whose statement says `"principal":"*"` gives `bucket.policy_write` with no `any-principal` finding. `documentPrincipals` reads `Principal`, `NotPrincipal`, `Effect` and `Statement` in their exact case.
   - **Inference:** whether IAM and S3 accept an element name in another case.
   - **Fix:** a document where a key `fold`s to one of those four names but is not that name gets `unread-document`. The strict parser already refuses two keys that fold to the same name, so a single lookup is enough.

7. **Hardening, inference only: a raw `;` in a form body or a query.**
   - **Verified:** `decodeFormComponent` and `decodeQueryComponent` accept a raw `;`.
   - **Inference:** that AWS's query parser does not split on it, and that botocore always percent-encodes it.
   - Refusing it costs nothing if botocore encodes it. One capture run would settle that.

**What found no fail-open:** the readers' other differential surfaces.

- Repeated and case-variant names in forms, JSON, XML and query strings.
- One content type per protocol, so no body is read by two parsers.
- `x-amz-target` off json rows, and `content-encoding` off S3.
- `%2F` only inside a rest-json label, never beside a dot part.
- `rpcUrl`, which also refuses RPCv2 CBOR paths. **Inference:** that those exist on these hosts.
- The XML grammar.
- **The S3 matcher.**
  - I re-derived its 13 groups from botocore. The only header that tells two operations in a group apart is `x-amz-copy-source`, for `PutObject` against `CopyObject` and `UploadPart` against `UploadPartCopy`. Step 3 settles both.
  - **Verified:** step 3 also refuses `PUT /k?tagging` carrying `x-amz-copy-source`, because it weighs every routed operation, not only the candidates. `hostile.test.ts` covers the rest.

## 2. Secret leakage

**No secret value reaches a target, fact, finding, refusal message or deny body in scope.**

- **Verified by reading:**
  - every `refuse` and `ClassifyRefusal` message is built from member paths, never values;
  - `walk` skips secret subtrees before the findings scan;
  - `answers.ts` carries only the flow's message and the proxy's request id.
- **Verified:** no secret member sits at `uri` or `querystring`, so `AwsClassification.url` carries none.

Two list gaps and one contract breach:

1. **One-time codes are missing from the list.**
   - **Verified:** none of these is on `secret-members.ts` or flagged `sensitive` in the model:
     - STS `AssumeRole.TokenCode` and `GetSessionToken.TokenCode`;
     - IAM `EnableMFADevice` and `ResyncMFADevice` `AuthenticationCode1` and `AuthenticationCode2`.
   - Because none is `sensitive`, `decisions.test.ts` "reviews every sensitive member" cannot catch them.
   - The list keeps S3's `x-amz-mfa` as "a one-time code", so the same reasoning covers these.
   - Their rows are locked, so the proxy never fetches them. But the redaction in step 8 keys on this list, so a denied call's code would reach its intent and audit row.
   - **Inference:** that `AssumeRole.ProvidedContexts[].ContextAssertion` is a bearer assertion and belongs on the list too.
2. **A passed role is read from inside a secret member.**
   - **Verified by reading:** `passed-roles.ts` reads `TaskInvocationParameters.RunCommand.ServiceRoleArn` on `RegisterTaskWithMaintenanceWindow` and `UpdateMaintenanceWindowTask`. `secret-members.ts` lists the whole `TaskInvocationParameters` as secret.
   - The value is a role ARN, so nothing leaks. But the module doc's "No secret member's value reaches a target" is false as written.
   - **Fix:** name the exception in `secret-members.ts`, or narrow the secret paths to the parameter and payload members under it.

## 3. Targets and accounts

1. **`accountMembers` misses two members that name an account.**
   - **Verified:** a `CreateModelInvocationJob` whose `outputDataConfig.s3OutputDataConfig.s3BucketOwner` is another account gives no `other-account` finding. The same member exists on `inputDataConfig`.
   - **Verified:** a `StartAutomationExecution` whose `TargetLocations[].Accounts` lists another account gives no finding. That call runs the automation in that account. `TargetLocations` also exists on `CreateAssociation` and `UpdateAssociation`.
   - Lower stakes because the row is locked: STS `AssumeRoot.TargetPrincipal`.
   - **Fix:** add `s3BucketOwner`, `Accounts` and `TargetPrincipal` to `accountMembers`.
2. **A destination bucket with no owner gets no finding.**
   - **Verified:** `PutBucketLogging` to `TargetBucket` `theirs`, and `PutBucketReplication` to `arn:aws:s3:::theirs` with no `Account`, both give a destination with an unknown account and no finding.
   - The source bucket gets `no-bucket-owner`. Bucket names are global, so the destination is the one that matters for export.
   - **Inference:** inventory and analytics destinations with no `AccountId` behave the same.
   - **Fix:** `no-bucket-owner` for an S3 destination whose account is unknown.
3. **A named grantee gets no finding.**
   - **Verified:** `x-amz-grant-read: id="…"` or `emailAddress="…"` on `PutObject` gives `bucket.acl_write` with no finding. So does a bucket policy with `Principal: {"CanonicalUser": "…"}`.
   - The gate cannot map a canonical id to an account.
   - **Fix:** a finding such as `named-grantee` for any `id=`, `emailAddress=`, `Grantee.ID`, `Grantee.EmailAddress` or `CanonicalUser`, so the approver sees that someone else is being granted access.
4. **S3 locations in job and command configs are not targets.**
   - **Verified:** `CreateModelInvocationJob`'s input and output `s3Uri`, and `SendCommand`'s `OutputS3BucketName`, produce no bucket target.
   - The rows ask or deny, but a grant scoped by model or document covers any bucket.
   - **Inference:** the same holds for the other Bedrock job creates.
5. **`StartAutomationExecution` lists `ssm.run` twice.**
   - **Verified:** `DocumentName` is in both `serviceTargets.ssm` and `operationTargets.ssm.StartAutomationExecution`. The probe gets two identical `ssm.run` actions.
   - **Verified:** a scan of the tables finds no other duplicate.
   - **Fix:** drop the operation entry, and add a test that no operation's target path is listed twice.

## 4. C53's ignored declared header: the judgement

**Verdict:** this is safe for botocore traffic on the evidence, but the safety rests on AWS behavior the gate cannot check. I recommend refusing, with one exception.

- **Verified:** the declared set is 83 names plus `x-amz-meta-` (`declaredHeaders`).
  - The proxy forwards and signs them, and `request_hash` binds them.
  - A header that is not a member of the matched operation therefore reaches AWS signed, while no classifier fact or finding sees it.
- **Verified:** the only header that routes between operations in the S3 model is `x-amz-copy-source`, and the matcher refuses it wherever it would be ignored (§1, "What found no fail-open").
- **Inference:** whether S3 acts on a header the model gives to another operation. Examples are `x-amz-acl` or `x-amz-grant-*` on `UploadPart` or `CompleteMultipartUpload`, `x-amz-tagging` on `CompleteMultipartUpload`, and `x-amz-rename-source` on `PutObject`.
  - **Verified:** the gate classifies `UploadPart` with `x-amz-acl: public-read` as `object.put`, and `PutObject` with `x-amz-rename-source` as `object.put`.
- **Verified, the cost of refusing:** of the 109 captures that read, only seven S3 configuration writes carry a declared header that is not a member of their operation, and it is always `x-amz-checksum-crc32`. They are `DeleteObjects`, `PutBucketPolicy`, `PutBucketLifecycleConfiguration`, `PutBucketTagging`, `PutBucketAcl`, `PutBucketReplication` and `PutPublicAccessBlock`. botocore adds that header beside the `x-amz-sdk-checksum-algorithm` member.
- **Recommendation:** in `locatedMembers`, refuse a declared header that names no member of the matched operation (`unknown-member`). Except `x-amz-checksum-*` on an operation that has a `ChecksumAlgorithm` member.
  - This turns an unverifiable assumption into a fail-closed rule, with no cost to botocore traffic the captures show.
  - The rule belongs in the reader, because the proxy does not know the operation.

## 5. Tests that claim more than they cover

1. **`classify/every-operation.test.ts`, "classifies to its row, with only the rows its entry adds beside it":**
   - it builds each read from required members only, with empty lists and maps;
   - it skips the readers;
   - it accepts any number of actions equal to the primary.
   - So it never exercises an optional also-row (ACL headers, `Tags`, `s3Location`), list fan-out or a duplicate. It passed over `StartAutomationExecution`'s doubled `ssm.run` (§3.5).
2. **`classify/captured.test.ts`, "finds every account in the request other than the credential's":** it does not, as §3.1 to §3.3 show.
3. **`classify/captured.test.ts`, "asks for an InvokeModel body holding s3:// or s3Location":** it tests the literal bytes only, with no escaped case (§1.1).
4. **`authorize/ask-refusal.test.ts`, the `holdMillis` 0 suite:**
   - it runs the GitHub module with a fake `retryRequest` that `JSON.parse`s the body and drops a top-level `client_token`;
   - **Verified by grep:** no AWS `retryRequest` or `holdMillis` exists yet. Only `github/gate.ts` sets them;
   - nothing tests the caps with `holdMillis` 0 (§6.1).
5. **`classify/captured.test.ts`, "never keeps a secret member's value, only its byte length":**
   - it checks the classification and nothing else;
   - no test checks that an `Unclassified` message raised on a secret member carries no value. It holds today by reading;
   - a mutation test over the secret members would pin it.

## 6. The C45 seams

**Verified correct:**

- `withRequestBodySha256` and `sameButBodySha256` move `request.bodySha256` only, in canonical form;
- `approveApproval` checks and applies in one `sql.withTransaction`;
- the ceremony keeps begin's intent text on the server;
- `pending_approval` is true exactly on `Pending` and on an abandoned hold that is still pending;
- with `holdMillis` 0, `hold` only reads.

Three points:

1. **With `holdMillis` 0, `heldApprovalsPerAgent` never binds.**
   - **Verified by reading:** `signals.hold` lasts only for the call's own scope, so an approval nobody waits on is never held.
   - The per-agent bound for an AWS agent is therefore `pendingApprovalsCap` (15), not 5.
   - **For David:** keep 15 for a module that does not hold, or apply the held cap to pending approvals created in the last `pendingTtlMs` for such a module. The first lets an agent stack three times the asks. The second keeps the permission-fatigue bound GitHub has, at the cost of an agent that legitimately has many asks.
2. **The approval record and its intent can name different requests.**
   - **Verified by reading:** after a join and then a finish, `store.apply` writes the signed intent text, which carries the earlier call's `bodySha256`. `request_id` keeps naming the latest call.
   - An audit reader then sees a request record whose body hash is not the intent's.
   - **Fix:** say so in the audit row (both hashes), or keep the joined text. The signature still covers it through `sameButBodySha256`.
3. **For step 6, the AWS `retryRequest`.**
   - Take out exactly the members with the `idempotencyToken` trait, at their paths, from the members the reader already parsed. Serialize the rest from those.
   - Never use a second parser, and never match a member by name alone.
   - Return `undefined` for a cut body.

## 7. spar-11 against the code

These spar-11 §1 items are built, verified by the suites and the probes above:

- 1, Converse-family `s3Location`;
- 2 to 4, the strict readers, `content-encoding` and the matcher;
- 8, `Tags`;
- 9, `Filters` gives `*`;
- 10, cut bodies;
- 11, `sensitive` against secret;
- 12, `%2F`;
- 13, the object-lock token as a secret.

Item 6, ARNs and accounts, is partly built; §3 lists what is missing. Items 5 (the mint guard) and 7 (the row placements) sit in the proxy or in the rows, and I did not re-check them here.

## Scope left out on purpose

- How the evaluator treats an action with no target of a rule's kind (§1.4, §3.4). That is step 6.
- The proxy's own refusals and its host table, which the S3 host parsing in `s3Target` relies on.
- Regenerating `models.gen.ts`, and checking the vendored service reference against the live one.
