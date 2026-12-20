# spar-11: the AWS gate design, both halves

Reviewed at `origin/main` `b10baca`:

- the gate half, `gate/docs/design/aws-gate.md` (`c903913`), cited as G§;
- the proxy half, `proxy/docs/design/aws-proxy.md` (`5010ad7`), cited as P§;
- the background: `gate/docs/design/cram.md` §4, §5, §13 and §14, `proxy/docs/seam.md`, `DECISIONS.md` (C1–C30) and `GLOSSARY.md`.

"Verified" means one of three things done this session:

- run against botocore 1.43.123 and boto3 1.43.123 in a scratch venv, through a `before-send` stub that answers locally;
- read in those models;
- read in AWS's service reference v1, fetched 2026-11-01 for iam, sts, bedrock, secretsmanager, ssm and s3.

"Inference" marks claims not checked. No request reached AWS.

The probe scripts are not committed. They are a model walker (input and output shapes, `sensitive` members, S3 routing groups, the declared-header rule, a service reference join) and a capture script. Each finding gives enough to rerun it.

## 1. Security gaps

1. **Bedrock inference reads S3 without `object.read`.**
   - **Verified:** `Converse`, `ConverseStream` and `CountTokens` take `s3Location {uri, bucketOwner}` in image, document, video and audio blocks. That is seven paths per operation.
   - **Verified:** botocore sends it as given. The capture sent `"source": {"s3Location": {"uri": "s3://other-bucket/secret.pdf"}}`.
   - **Verified:** the shape documents `bucketOwner` as "if the bucket belongs to another AWS account".
   - `bedrock.invoke` is `allow` (G§2). So the agent can have the model read, and repeat back, an object the key can reach. That is the data read that `cram.md` §13 item 11 makes `ask`.
   - **Verified:** the body of `InvokeModel` and `InvokeModelWithResponseStream` is an opaque blob (`payload: body`) in the model's own format. The model files cannot tell the gate where an S3 URI sits in it.
   - **Inference:** that Bedrock reads the object with the caller's permissions.
   - **Fix:**
     - an `s3Location` in a Converse-family call adds `object.read` (bucket, key, owner);
     - an `InvokeModel` body holding `s3://` or `s3Location`, or a truncated one, is `ask`;
     - `docs/deploy.md`'s IAM policy denies `s3:GetObject` under `aws:CalledVia` `bedrock.amazonaws.com` (inference: the condition key was not checked against the service reference).
   - This turns Q2 into a security question. A gateless runtime credential would make these reads unasked.

2. **The authorize-path parsers are unspecified, and the docs need them strict.** G§3 says where the operation and members come from. It does not say how the parsers treat:
   - a repeated form parameter or JSON key (`Action=ListRoles&Action=CreateAccessKey`, `{"SecretId": "dev/x", "SecretId": "prod/db"}`);
   - a case variant (`action=`, `secretId`);
   - a member the input shape lacks;
   - `x-amz-target` on a query or REST host (it is a declared header for the whole gate, P§10);
   - a query-protocol body whose `content-type` is not form-urlencoded;
   - a body that parses both as JSON and as a form.

   How AWS's servers read each case is unknown (inference). If the gate keeps the first `SecretId` and AWS the last, a rule `secret.read secret=dev/*` allows `prod/db`. The fetch side is already strict: P§9 strict form, proxy D40.

   **Fix:** the classifier takes:
   - every name once, with the exact case;
   - only members of the input shape, with `.member.N` expanded;
   - `+` decoded as a space in form bodies. botocore sends `+`: verified, the `CreatePolicy` body carried `%3A+%22`;
   - the protocol's content type;
   - `x-amz-target` only on json rows.

   Anything else is `Unclassified`. The same holds for rest-json labels and query strings, and for S3 query keys (item 4).

3. **Request `content-encoding` on the RPC hosts.**
   - `content-encoding` is in the forwarded set (`seam.md` §1).
   - The generic flow gunzips a gzip body before classifying: `gate/apps/web/src/server/authorize/flow.ts` `plainBody`, with `Z_SYNC_FLUSH` and an empty body on error.
   - **Verified:** no operation in scope has a `requestcompression` trait.
   - Whether IAM, STS, Secrets Manager, SSM or Bedrock decode a gzip request body is unchecked. Either way the gate classifies bytes that AWS does not read the same way.
   - **Fix:** the proxy refuses `content-encoding` on every table host but S3, where it is object metadata. The AWS module never gunzips.

4. **S3 operation matching.** G§3 says "two operations matching one request, or none, is `Unclassified`". Verified on the S3 model: grouping operations by method, path template and literal query keys, with `x-id` ignored, gives 13 groups of two or more.
   - **Identical wire:** `GetBucketLifecycle` and `GetBucketLifecycleConfiguration`, the matching `Put` pair, and `Get`/`PutBucketNotification` with their `…Configuration` twins. Under the rule above, every lifecycle and notification call is denied.
   - **`ListBuckets` and `ListDirectoryBuckets`** are both `GET /`, so `aws s3 ls` is `Unclassified`. Directory-bucket operations (`ListDirectoryBuckets`, `CreateSession`) serve hosts outside the table. They should leave the general-purpose host's operation set.
   - **Told apart only by a required query member or a header:**
     - `GetObject` and `ListParts` (`uploadId`);
     - `DeleteObject` and `AbortMultipartUpload`;
     - the Get and List pairs for analytics, inventory, metrics, intelligent-tiering and annotations;
     - `PutObject`, `UploadPart`, `CopyObject` and `UploadPartCopy`.

   The dangerous direction is a key the gate routes on but S3 ignores. `GET /b/k?uploadId=` (empty) or `GET /b/k?ACL` could read to the gate as `ListParts` or `GetObjectAcl`, both `read` and `allow`, and to S3 as `GetObject` (inference on S3's routing).

   **Fix:** write the matcher spec. Required members present and non-empty. Subresource keys case-sensitive and bare. Every other key a member of the matched operation. `x-id` never picks an operation (inference: S3 ignores it). Aliases collapse to the current operation. Anything else is `Unclassified`.

5. **The mint guard misses JSON answers.**
   - The guard matches XML elements on IAM and STS (P§8), and `accept` is forwarded.
   - **Inference:** AWS Query services answer in JSON when the client sends `Accept: application/json`. Then `CreateAccessKey`'s secret arrives as `"SecretAccessKey":` and passes the guard. One real STS call settles it.
   - **Fix:** match each marker as both an XML element and a JSON key on every guarded host, whatever the content type. Or drop the client's `accept` on query rows.
   - **Verified:** the marker list matches the models. The `sensitive` outputs on IAM, STS and SSM are `SecretAccessKey`, `ServiceCredentialSecret`, `ServicePassword`, `Base32StringSeed`, `QRCodePNG`, `WebIdentityToken`, and SSM's `SecretAccessKey` and `SessionToken`. STS's `SessionToken` is not marked `sensitive`, and P§8 lists it anyway.

6. **Cross-account and ARN-form targets.** The rule scope is the credential's account and region, and conditions glob target names (G§6). A request can name another account's resource:
   - `SecretId` and SSM `Name` take full ARNs.
   - S3 bucket names are global. A rule `bucket=acme-*` also matches a bucket an attacker makes in their own account, so an allowed `object.write` becomes exfiltration.
   - Converse's `bucketOwner`.
   - KMS keys: `x-amz-server-side-encryption-aws-kms-key-id`, and Secrets Manager's `KmsKeyId`.
   - Destinations in replication, inventory, logging and notification configurations, and in Bedrock job outputs.

   Also, SSM `GetParameter` on `/aws/reference/secretsmanager/{secret}` returns a Secrets Manager secret (inference: from AWS's SSM docs, not read this session; the botocore docs for `GetParameter` do not mention it, verified). It classifies as `parameter.read` under that name.

   **Fix:**
   - parse ARNs into account, region and name, and scope rules on the resource's account;
   - an S3 rule or grant matches only when the request carries `x-amz-expected-bucket-owner` equal to the mapped account; otherwise `ask`;
   - a finding for any account in the request other than the credential's;
   - classify `/aws/reference/secretsmanager/*` as `secret.read` on that secret.

   `cram.md` §4 named "resource ARN pattern" as part of the scope. G§6 drops it without a C entry.

7. **`write.other` and `read` hold operations that are not low-impact.**
   - `write.other` is `ask`, but it is not on the high-impact list (G§6), so an agent proposal can turn it to `allow`. Verified present in it:
     - SSM `PutResourcePolicy`, `DeleteResourcePolicy` and `ModifyDocumentPermission`. All three are permission management in the service reference (verified); they share parameters or documents, and `All` makes a document public.
     - SSM `UpdateDocument`, `UpdateDocumentDefaultVersion`, `StartAssociationsOnce`, `RegisterTargetWithMaintenanceWindow`, `UpdateMaintenanceWindowTarget` and `UpdateServiceSetting`. Each changes what runs on managed nodes or which role SSM uses.
     - S3 `PutBucketReplication`, `PutBucketInventoryConfiguration`, `PutBucketLogging`, `PutBucketNotificationConfiguration` and `PutBucketLifecycleConfiguration`. These copy, list or delete a bucket's data elsewhere.
   - G§2 says permission management "all lands in" policy rows. That holds for IAM only.
   - `read`, which is `allow`, holds these Read-level operations (verified in the service reference):
     - SSM `GetCommandInvocation` and `ListCommandInvocations`: command stdout and stderr;
     - SSM `GetDocument`;
     - S3 `GetObjectAnnotation`: its payload;
     - SSM `GetDeployablePatchSnapshotForInstance`: `SnapshotDownloadUrl`, a presigned link that works without the proxy.
   - **Fix:**
     - rows for SSM sharing, for SSM writes that change what runs on nodes, and for S3 bucket configurations that send data out, all high-impact;
     - `write.other` high-impact;
     - command output and annotations as data reads;
     - the presigned-URL read `deny`;
     - `decisions.test` fails on any `IsPermissionManagement` operation, in any service, outside a policy row.

8. **Principal tags at creation.**
   - **Verified:** `CreateUser` and `CreateRole` take `Tags`.
   - `TagUser` and `TagRole` are locked as ABAC grants (G§2), while the create path is `ask`.
   - **Fix:** a create that carries `Tags` is `iam.policy_grant`, so it is locked.

9. **`BatchGetSecretValue` by filter.**
   - **Verified:** its input has both `Filters` and `SecretIdList`.
   - A filtered read names no secret.
   - **Fix:** its target is `*`. Only a rule whose secret condition is `*` matches it. A missing target never matches a glob.

10. **Truncated rest-json and S3 XML bodies.**
    - G§3 step 4 defines truncation for `query` and `json` only.
    - rest-json bodies carry `roleArn` (the Bedrock jobs) and `s3Location` (item 1).
    - **Verified:** S3 `DeleteObjects` carries its keys in the XML body (`<Delete><Object><Key>a</Key>…`), so a key-scoped rule needs the body.
    - **Fix:** a truncated rest-json body, or a truncated S3 configuration or delete body, is `Unclassified`. A Converse call with inline media past 64 KiB then needs item 1's choice.

11. **`sensitive` does not mean secret.**
    - **Verified:** 54 operations in scope have `sensitive` output members, and no row of the action table names them: 26 Bedrock, 3 runtime, 21 SSM, 4 S3. That is beyond `GetRandomPassword` and `ListVirtualMFADevices`, which G§2 and G "Unverified" discuss.
    - Most of these mark personal data or log redaction: names, descriptions, IP addresses, KMS key ids.
    - A few carry secrets in practice: SSM maintenance-window `TaskParameters` and `Payload`, and association and command `Parameters`.
    - So the `decisions.test` rule of G§3 ("Upkeep") fails on all 54.
    - The redaction rule of G§3 ("What the classifier never keeps") would hide an input like the KMS key id that item 6's finding needs. The proxy's record shows that same value as a declared header.
    - **Fix:** both rules read a reviewed list of secret-bearing members, not the `sensitive` flag.

12. **An encoded `/` in Bedrock labels.**
    - **Verified:** `Converse` with an application inference profile ARN goes out as `/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aapplication-inference-profile%2Fabc123/converse`.
    - Proxy D16 refuses an encoded `/` in every path. So every call by ARN is refused: inference profiles, provisioned throughput, imported and custom models, prompts, and the control plane's Get and Delete by ARN.
    - This fails closed, but it breaks a main path, and the fix touches a security decision.
    - **Fix:** on rest-json table hosts only, allow `%2F` inside one segment. The allowlist matches it as one segment, so `/model/*/invoke-with-bidirectional-stream` still denies. The gate decodes it as part of the label. S3 keeps the refusal. Add a signer vector.

13. **Smaller items.**
    - `x-amz-bucket-object-lock-token` is a token from AWS Support. The request record would serve it to anyone who holds the request id (P§10 item 13). Leave it out of the declared set.
    - `x-amz-meta-*` must go through the proxy's repeated-header refusal. `internal/proxy/inject.go` `forwarded` checks fixed names only.

## 2. Contradictions

| # | Where | Conflict | Resolution |
|---|---|---|---|
| 1 | G§9 item 3, G§3 step 1 vs P§10 item 3 | The gate has `signing` present only for sigv4, with no `service_model`. The proxy has it always present and `null` off AWS, with `service_model`. | The gate takes the proxy's shape, and step 1 classifies by `service_model`. |
| 2 | G§3, G§9 items 4 and 17 vs P§5 | The gate declares `x-amz-trailer` and `x-amz-decoded-content-length` and asks the S3 signer to handle the trailer. The proxy refuses `aws-chunked`. | The proxy's design. **Verified:** under `when_required`, `PutObject` and `UploadPart` go out plain with the body's SHA-256. `DeleteObjects` sends its CRC32 in a header under both settings. The gate drops the two names and item 17. |
| 3 | G§9 item 4 vs P§10 | The gate has a hand list; the proxy derives the set by a rule. | The rule. **Verified:** it gives 84 names, `x-amz-target` included, plus the prefix `x-amz-meta-`, with the exclusions P§10 states. |
| 4 | G§9 item 10 vs P§10 item 10 | The gate wants the fetch content type carried; the proxy derives it. | Derived. |
| 5 | G§5 vs P§10 "deny template" | The gate says only that "XML text is escaped" and sets no length bound. The proxy accepts only `&amp;`, `&lt;` and `&gt;`, and a message of 1 to 4096 characters. A common escaper writes `&quot;` or `&apos;`. Either that or a longer message turns the deny into a 503. | `answers.ts` escapes exactly as the proxy reads and truncates at 4096. `aws_denies.json` holds a quote and an over-long message. |
| 6 | G§9 item 6 vs P§10 | The gate allows any of three codes on any protocol; the proxy pairs the codes with the protocol. | The proxy's pairing. |
| 7 | G§8 | "Every lookup runs inside an authorize call", but the account lookup runs from the policy page, and `seam.md` §2 needs no call. `bucket.acl_write` covers ownership controls, but §8 has no `?ownershipControls` lookup, although the P§9 floor allows one. | Fix the sentence and add the lookup. |
| 8 | G§7 and Q10 vs `proxy/internal/admin/assets/app.js` `ceremonyChecks` | The vault page tells a person whose record is gone to "let the agent retry, which opens a new approval". For an AWS approval that keeps its opening request id, the retry joins that approval instead. Once the opening record is gone, the approval cannot be tapped for the rest of its hour. | See the answer to Q10 in section 3. |
| 9 | `cram.md` §4 vs G§6 | The approved plan's scope includes a "resource ARN pattern"; the gate doc has names only. | ARN scope (item 6), or a C entry that drops it. |
| 10 | `cram.md` §5 vs G§4 | The plan has the approval page show the client's `user-agent`; the gate's hero does not. | Add it. The call carries it. |
| 11 | `seam.md` §1 vs P§10 | The `no-gate` deny is `text/plain`, so the AWS shape check turns it into a 503. | It fails closed. The seam text and the checker's vectors should name the case. |
| 12 | Proxy D16 vs P§4 canonical URI | The signer's canonical URI handles `%2F`; the allowlist refuses it first. | Item 12. |
| 13 | Proxy D144 | Its reason, "a round trip before each streamed model call would gate nothing", no longer holds for Bedrock (item 1). | The C entry that puts the runtime in the gate supersedes D144 for Bedrock. |

## 3. Open questions

**T** means a technical question with a recommendation, for the PMs to settle. **D** means a product or policy choice for David. Duplicates are merged.

| Questions | | Answer |
|---|---|---|
| G1 | T | One gate `aws` and one preset `aws`. C11 lets a credential carry one gate, and one key pair spans every service. |
| G2 = P5 | T | The runtime goes in the gate. Item 1 makes this a security question: a gateless twin would read S3 and run `StartAsyncInvoke` unasked. It supersedes D144 for Bedrock (row 13). The cost is a gate round trip per inference call, unmeasured. 5c measures it. |
| G3, the source | T | botocore at a pinned tag plus the service reference, as G§3 proposes. |
| G3, the cadence | D | **A.** By hand when an agent hits an unknown operation: no cost, but stale until someone hits it. **B.** A scheduled job that opens the diff: billed minutes (unmeasured), and new operations surface within days. |
| G4, the names | T | Keep the rows, plus the additions of items 7 and 8. |
| G4, caps and widths | D | **A.** Every AWS ask `exact` with no caps: the safest, and every upload asks. **B.** Time-and-use caps and a key prefix width for `object.read`, `object.write` and `bedrock.async_invoke`: fewer taps, and an approval then covers keys the person never saw. |
| G5 | T | Lock what the doc lists, plus `RemoveUserFromGroup` (it can drop a group's `Deny`, and agents rarely need it), plus a create that carries `Tags` (item 8). |
| G6 | D | **A.** Keep bucket and secret policy writes `ask`, with findings. **B.** Lock a write that names `*` or another account. Locking matches the identity-policy rule but stops legitimate sharing; `ask` relies on the person reading the finding. |
| G7 | D | **A.** `ssm.run` stays `deny`, so a person may allow it with a rule. **B.** Lock it: it runs code with the nodes' roles and can read their credentials, which is close to minting. The recommendation is B, with `ssm.session` locked either way. |
| G8 | D | **A.** Object writes `ask`, as the defaults have it. **B.** `allow` a write with no ACL header, a bucket owner equal to the mapped account (item 6) and no foreign KMS key. B saves a tap per upload but allows overwrites and deletes. The recommendation is A until grants exist. |
| G9 = P11 | T | 403. The codes are fixed per protocol. `CramApprovalPending` is fixed. Better still: key P§10's eviction priority on a seam member of the deny, such as `opened_approval: true`, rather than on the body code. Then GitHub's "waiting" records get the same protection, and the proxy reads no gate vocabulary. |
| G10 | T | Keep C21 for AWS too. On a join, move the request id to the latest call and rebuild the intent's `request.bodySha256` from it. The retry digest already ties the two calls. The record the page reads is then always the latest call's, and a lost record heals on the next retry. Keep P§10's eviction order as well. |
| G11 | T | One AWS candidate per call; several are denied. The policy page checks the mapping with `GetCallerIdentity`. |
| G12 | T | `deny`. Settled by `cram.md` §4. |
| G13 | T | Deny over 64 KiB, as P§10 keeps it. The refusal names the 64 KiB bound. |
| G14 | T | SSE-C and MFA delete are unsupported. Their headers carry secrets the record would serve. |
| G15 | T | Refuse, not strip. Adopted in P§10 item 5. |
| G16 | T | A failed lookup denies, as for GitHub (`seam.md` §2). |
| G17 | T | Extend the list with `write.other`, the SSM and S3 rows of item 7, `secret.write` and `parameter.write`. |
| G18 | T | The module's own reader, with no DTD, the five predefined entities, and bounds on depth and size, plus fuzz vectors. It reads hostile input, the agent's S3 configuration bodies, so a general dependency adds surface. |
| P1 | D | **A.** `AKIA` keys only, refused at put: simple, but a long-term key sits in the vault. **B.** Also accept `ASIA` keys with a session token: shorter-lived, but the person seals again every few hours, since refreshing needs `sts.credential_mint`, which is locked. The recommendation is A. |
| P2 | D | Which account and IAM user run the live smoke test. No recommendation. Needed only after 5c. |
| P3 | D | **A.** The single `credential.put` flow: the key stays in `~/.aws/credentials` until the person removes it. **B.** `credential.put` gains `put_many`'s `intake` member: a mixed upload needs two seals. **C.** `put_many` accepts a new `aws` credential and never replaces one that carries a gate: this amends C11. The recommendation is C, which P§16 argues. |
| P4 | D | The `PRODUCT.md` "Allowlist" wording. The recommendation is to accept it, with item 5's JSON markers in the guard. |
| P6 | T | Yes (row 1). |
| P7 | T | Yes, less `x-amz-bucket-object-lock-token` (item 13). |
| P8 | T | Yes. Captures agree (row 2). |
| P9 | T | `cram setup` writes `addressing_style = path`, and per-bucket hosts stay optional. `s3.{r}` is in every preset, so path style already reaches every bucket. Per-bucket hosts add setup but no security. |
| P10 | T | Derived. |

## 4. What 5b must not start without

1. **The parser spec** (items 2, 3 and 4), before gate step 3, "Protocol readers": strict members, content types, no `content-encoding`, and the S3 matcher.
2. **The answers to G2/P5, P6, P7, P8, P10, G9/P11 and G10,** before the joint seam commit (P§14 step 2 with gate step 2, C10).
3. **A decision on the encoded `/`** (item 12), before proxy step 2. Without it, every Bedrock call by ARN fails in 5c.
4. **Mint guard markers in both forms** (item 5), before proxy step 4.
5. **The `decisions.test` rule and the redaction list** (item 11), before gate step 1, whose done criterion runs that test.
6. **The Bedrock S3 decision** (item 1), the cross-account scope (item 6) and the row additions (items 7 to 10), before gate step 4, "Classifier and action table".
7. **David's answers:**
   - P1 before proxy step 1;
   - P3 before proxy step 6;
   - P4 before the mint guard's C entry;
   - G4, G6, G7 and G8 before gate step 6, "Policy";
   - G3's cadence by the end of 5b.
