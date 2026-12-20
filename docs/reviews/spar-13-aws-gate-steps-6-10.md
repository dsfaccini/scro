# spar-13: the gate's AWS code, 5b steps 6–10 and the C69 fixes

Reviewed at `origin/main` `119dceb`, by decision entry:

- C68, step 6: `gate/packages/core/src/aws/` `policy.ts`, `grant.ts`, `recheck.ts`, `policy-diff.ts`, and the generic evaluator's `atLeast` floor (`gate/packages/core/src/policy.ts`);
- C69: the spar-12 fixes;
- C72, step 8: `aws/intent.ts` (`awsRetryRequest` among it) and `aws/present.ts`;
- C74, step 7: migration `0023_gate_keys`, the stores keyed by gate, `gate-registry.ts`, and the policy, proposal and approval paths for each gate;
- C71 and C75, step 9: `aws/lookup.ts`, `apps/web/src/server/aws/read-through.ts`, and the credential map's `GetCallerIdentity` check;
- C76 and C77, step 10: `apps/web/src/server/aws/gate.ts`, `gates.ts`, the deny for a render model that is too large, and the deny texts in `answers.ts`.

The design is `gate/docs/design/aws-gate.md`. spar-12 is `docs/reviews/spar-12-aws-gate-code.md`.

"Verified" means one of these, done this session:

- run in a scratch extract of `119dceb` (`git archive`, then `bun install --frozen-lockfile`). The core AWS suites pass there. Probes are vitest files that call `classifyAwsCall`, `evaluateAws`, `awsGrantCovers`, `awsRetryRequest` and `classifyAwsWithLookups`, the last with a fake resolver that records each lookup;
- read in the code;
- read in botocore 1.43.123's models.

"Inference" marks claims not checked. No request reached AWS. The probes are not committed.

## 1. Calls allowed beyond what a signed rule or grant covers

1. **A grant ignores the facts the person approved.**
   - **Verified:** `awsGrantCovers` compares the agent, action, operation, account, width and targets. It compares none of the action's facts or members.
   - **Verified by probe:**
     - an `exact` grant made from `GetParameter {"Name":"/app/db"}` covers `GetParameter` with `"WithDecryption":true`;
     - a `keyPrefix` grant made from a put to `uploads/a.txt` with `If-None-Match: *` (`createsOnly: true`) covers a put to `uploads/b.txt` without the header, which replaces any object already there;
     - an `exact` grant made from `DELETE /k/a` covers `DELETE /k/a?versionId=v1`.
   - **Inference:** a person who approves a read that does not decrypt, a create, or a delete that leaves a delete marker does not expect to have granted, for 20 to 50 uses, a decrypted read, an overwrite, or the permanent delete of a version. The intent shows each of these members as a fact, so the person sees them on the first call, but the grant does not keep them.
   - **Fix:** keep in the grant scope the facts that change what the call does: `createsOnly`, and whether a `VersionId` or `WithDecryption: true` is present. Make `awsGrantCovers` compare them. Alternatively, offer no grant for a call that has none of them, so a grant never carries more than the call it came from.

2. **A selector beside a named instance hides the instances the selector picks.**
   - **Verified:** the classifier skips every `selector` member. `ruleFacts` treats a kind as unknown only when the action has no target of that kind.
   - **Verified by probe:** `SendCommand` with `"InstanceIds":["i-dev1"]` and `"Targets":[{"Key":"tag:Env","Values":["prod"]}]` gives `ssm.run` with `instance: i-dev1` and an empty `unknownNames`. Under an `allow` on `document: AWS-RestartEC2Instance, instance: i-dev*` the call is **allowed**. The same call with `Targets` alone is denied.
   - **Inference:** whether SSM accepts `InstanceIds` and `Targets` in one call. botocore's documentation for both members does not say they exclude each other. `CreateAssociation`'s `InstanceId` and `Targets` take the same path.
   - **Fix:** if a request holds any `selector` member, add its kind to `unknownNames` even when a named target exists. Or refuse a call that holds both.

3. **An `allow` on a bucket's export lets the export go to any account's bucket.**
   - **Verified by probe:** a policy holds `{action: "bucket.export_write", when: {bucket: "my-bucket"}, mode: "allow"}` and an `iam.pass_role` allow for the role. Under it, `PutBucketReplication` on `my-bucket`, with its owner header set and the destination `arn:aws:s3:::theirs` with `Account` `210987654321`, is **allowed**.
     - The `account` fact is unknown, because the targets are in two accounts. The rule names no account, so that doubt does not stop it.
     - `bucketOwner` is `matches`, because the owner rule (`ruleFacts`, `bucketOwnerMatches`) reads only the `bucket` target.
   - **Verified:** `destination` is not a condition key (`awsConditionKeys`), so no rule can name the destination.
   - **Inference:** a person who allows exports from their own bucket does not expect to allow replicating every object, or shipping the access logs, to another account. `PutBucketLogging` and the analytics and inventory destinations take the same path.
   - **Fix:** make the S3 owner rule floor an `allow` at `ask` when any `bucket` or `destination` target is in another or an unknown account. Or make `destination` a condition key.

4. **A `resource` pattern on an IAM ARN is matched case-sensitively, while the conditions ignore case.**
   - **Verified by probe:**
     - a deny on `resource: arn:aws:iam::123456789012:role/admin*` catches a job that passes `…:role/admin`;
     - a job that passes `…:role/Admin` gets `ask`, from the default rule, instead of `deny`;
     - a deny on `when: {role: "admin*"}` catches both, because `globMatchesFolded` folds role names.
   - **Inference:** whether IAM and the services that take a role ARN resolve `role/Admin` to the role `admin`. IAM does not tell role names apart by case.
   - **Fix:** fold the resource part of an IAM ARN in `scopeMatches`, as `conditionMatches` folds the name. Or document that a deny on an IAM principal belongs in a condition.

5. **C69's change to §1.4 is sound for selector-only calls.**
   - Instances picked by tag stay unknown, and an `allow` on `i-dev*` does not match them: verified by probe and by `hostile.test.ts`.
   - I agree with leaving them unknown rather than naming them `*`, since only secret and parameter names are read as sets.
   - Item 2 above is the remaining gap.

Where I found nothing to fix:

- **Account, region and resource doubt:** an unknown value matches only `*` in an `allow`, and matches every `ask` and `deny` (`scopeMatches`).
- **Name sets:** an `allow` matches a set only when its pattern covers the whole set; an `ask` or `deny` matches when the two overlap (`conditionMatches`). Globs are prefix-only (`pattern.ts`), so prefix logic is complete.
- **Floors** (`matchAtLeast`, applied by `strictestMode` over the winners):
  - the owner rule;
  - a delete that bypasses governance retention, which also gets no grant width;
  - the revoke floor.
- **`keyPrefix` grants** need a `/` in the key and never cover a delete. Each use rechecks the owner rule and the width.
- **The re-check** compares targets with their account and region, plus each lookup's documents. `consumeApproved` also refuses another credential.
- **The retry digest** covers every member the reader parsed except the model's idempotency tokens, so a join requires the same parsed call.
- **The grant caps on lookup actions:** every action that runs a lookup has cap `none`, so no grant skips a lookup.

## 2. Confusion between gates (step 7)

Verified, with nothing to fix:

- **Every store query filters by gate:**
  - the approval store in `approvals/store.ts`;
  - grants (`grant-store.ts`), with active, live, revoke and spend;
  - `proposal-store.ts`, except the two agent counts, which span gates as C74 intends;
  - `policy/store.ts`.
- **Lookup by id:** `findApprovalOn` asks each gate's store for the id, and every store looks it up by id and gate. Approval ids are unique within one table.
- **Approval challenge:** `approval.finish` verifies over the intent, grant scope and a fresh nonce from the ceremony, so a signature cannot move to another approval.
- **Gate selection:**
  - a policy ceremony stores the gate it began with, and finish signs into that gate's store;
  - a draft's gate picks the served gate;
  - a request that names no gate is GitHub's.
- **Migration `0023`:**
  - `policy_versions` and `proposals` copy every column from migrations 0002, 0003, 0009, 0015 and 0022;
  - existing rows become `github`;
  - the new foreign keys are `(gate, version)`;
  - the old `proposals` table is dropped before the old `policy_versions`;
  - `proposals_by_agent` is created again;
  - no other table references either one.

One finding:

1. **No render-model check ties a signed policy change, or its base, to the model's gate.**
   - **Verified:** `policyProblem` in `core/src/render-model.ts` checks the base change's `kind` and that its version follows on, and nothing else. It never compares `change.gate`, or the base change's `gate`, with `model.gate`. The vault page's check in `proxy/internal/admin/assets/render-model.js` does the same. I read that file only for this.
   - **Verified:** both gates number their versions from 1, and GitHub's change has no `gate` member, as D75 requires.
   - **Inference:** a gate process that builds a wrong model can send GitHub's version N, with its change and assertion, as the base of AWS version N. The assertion verifies, and the vault page's `policyEdits` then compares the new AWS policy against GitHub's. Both policies have `rules` and `grantCaps`, so an identical rule such as `{action: "read", mode: "allow"}` reads as unchanged. This needs a gate process that is wrong or compromised; the change the person signs is still the whole new policy.
   - **Fix:** in both checks, require that `change.gate` equals `model.gate` for a gate whose change names it and is absent for `github`, and the same of the base change. This belongs to the proxy PM as well.

## 3. Lookups (step 9)

Verified, with nothing to fix:

- **When lookups run:** `classifyAwsWithLookups` looks up only when the call's decision is `ask`, only for the actions asked about, and only with exactly one candidate.
- **A failed lookup:**
  - `gatherAwsIntent` makes the call unreviewable, so opening an approval denies;
  - the re-check (`awsRecheckDifference`) denies the consume of an approval and the spend of a grant;
  - joining a pending approval answers `waiting`, never `allow`.
- **What is fetched:** no lookup operation is on `never_fetch` in `proxy/docs/testdata/aws_floor.json`, which has 30 entries; checked by a script. Each is a `Get`, `List` or `Describe` read.
- **The revoke lock:** each of the 8 operations on the `iam.policy_revoke` row has a reader for its removed document (`removedDocument`). Any other operation fails its lookup, and a failed lookup becomes `iam.policy_grant`, which is locked. `mayHoldDeny` treats any `Effect` other than exactly `Allow`, or a `Statement` or `Effect` key in another case, as a possible deny.
- **Encoding and reading answers:**
  - `awsEscape` and `s3KeyPath` encode;
  - a bucket name and a region must match their patterns;
  - a `404` counts as "none" only when its code is the row's own;
  - XML and JSON answers are read strictly, and a list of more than one page fails (`IsTruncated` must be `false`).
- **Deny details:** a deny names only the operation, the status and an AWS error code that passes `safeCode`, never a body.

Findings:

1. **The passed-role lookup drops the ARN's account.**
   - **Verified by probe:** a `CreateModelInvocationJob` whose `roleArn` is `arn:aws:iam::210987654321:role/batch` sends `GetRole` with `RoleName=batch`, using the credential, so in the credential's account. `passedRole` takes `role.name` only.
   - **Inference:** when the credential's account has a role of the same name, the approval shows that role's trust policy and policies as "role batch, as IAM has it now". They are not the passed role's. The `other-account` finding is beside them, but the documents mislead.
   - **Fix:** fail the lookup, which denies, when the role's account is not the credential's. Or label the documents with the account they came from.

2. **The S3 lookups send no expected owner.**
   - **Verified:** `s3Read` sends no `x-amz-expected-bucket-owner`.
   - **Inference:** for a bucket the request names without an owner, the approval may show another account's policy, ACL or public access block. The `no-bucket-owner` finding is beside it.
   - This is display only: AWS refuses the write itself when the owner header is wrong.

3. **A credential map entry is checked once, when it is signed.**
   - **Verified:** `awsCredentialMapIssue` skips every entry the policy in force already holds. Nothing checks an entry again later.
   - **Inference:** I did not check whether the proxy process lets a credential id's key pair be replaced, for rotation or a second import. If it does, and the new pair is in another account, every rule scoped to the mapped account matches calls that land in the new one. A target given by name counts as the credential's account.
   - **Fix:** check `GetCallerIdentity` again when the proxy process reports that a credential's key changed, or on a schedule. Treat a mismatch as unmapped.

## 4. Secret leakage

Verified, with nothing to fix:

- **The intent's facts:** `carried` and `shownJson` leave out every subtree covered by a secret member, show a blob only as its byte length, and drop idempotency tokens.
- **What reaches the intent:** the retry body is only hashed. `userAgent` is cut at 1024 characters.
- **Deny texts:** `awsActionText`, `awsUnclassifiedMessage` (host and path, no query) and `notShown` name actions, targets and AWS error codes only.
- **The agent API:** an approval exposes its summary and actions, not its facts.

One finding:

1. **The retry digest is an unsalted hash of the secret value.**
   - **Verified by probe:** for `PutSecretValue` with `ClientRequestToken`, `awsRetryRequest`'s body is `{"SecretId":"prod/db","SecretString":"hunter2"}`. It drops the token, which is botocore's random UUID, and keeps the secret member.
   - **Verified:** `CreateSecret` and `UpdateSecret` also carry `ClientRequestToken`.
   - **Verified:** the digest lands in three places:
     - it is signed as the fact `aws:retry-digest`;
     - it sits in the approval's stored intent and on the vault page;
     - the `approval.create` audit row holds the fingerprint built from it.
   - **Inference:** anyone who reads the intent, the database or the audit log can test guesses at a low-entropy `SecretString` offline. Before the token was dropped, the random token salted `body_sha256`. The token the request carries is unrelated to the secret, so dropping it is what exposes the secret value.
   - **Verified:** `PutParameter` has no idempotency token, so its `body_sha256`, which every intent carries as `bodySha256`, is already an unsalted hash of a `SecureString` `Value`. That exposure predates step 8.
   - **Fix:** for a call that carries a secret member, hash the body with a key the gate holds (HMAC), both for the retry digest and for the `bodySha256` and fingerprint stored with it. Or leave the digest out of the facts and audit only the keyed form.

## 5. Test names that claim more than they test

1. **`policy-diff.test.ts`, "agrees with the evaluator on the calls it covers":**
   - **Verified:** it calls `evaluateAws` only, never `awsPolicyDiff`, so it says nothing about how the diff relates to the evaluator.
2. **`classify/hostile.test.ts`, "leaves the instance unknown on every operation that picks nodes by a selector", and `policy.test.ts`, "… no instance it cannot see":**
   - **Verified:** every case is a selector alone. The case in §1.2, a named instance beside a selector, is untested and allowed.
3. **`read-through.test.ts`, "the fake proxy refuses what the proxy process refuses":**
   - **Verified:** `test/fake-aws-proxy.ts` copies the proxy's checks by hand and reads no shared vectors. A grep for `testdata`, `aws_floor` and `never_fetch` finds none.
   - It cannot tell when the proxy's floor drifts from it.
4. **`grant.test.ts`, "exact: the same operation on the same targets, account and owner":**
   - accurate as written, but nothing tests that a grant does not cover a call whose facts differ (§1.1).

## 6. The C69 fixes

**Verified:** I re-ran spar-12's probe file against `119dceb`, unchanged.

| spar-12 item | Result |
| --- | --- |
| §1.1, S3 links in a JSON body | Closed. The escaped key, the escaped `s3:\/\/`, and an `s3Location` inside `additionalModelRequestFields` or `modelInput` each add `object.read` and `body-may-name-s3-object`. |
| §1.2, Object Lock headers | Closed. `PutObject` with Object Lock, `CopyObject` and `CreateMultipartUpload` with a legal hold add `object.delete`. |
| §1.3, SSM reference path in another case | Closed. `/AWS/Reference/SecretsManager/…` reads as `secret.read`, and `GetParametersByPath` under it in any case is refused. |
| §1.4, instances picked by tag | Closed for a selector alone; see §1.2 and §1.5 above. |
| §1.5, bypassing governance | Closed: `bypassesGovernance`, its finding, the `ask` floor and no grant. A header value of `True` or `TRUE` is refused as `bad-value`, which fails closed. |
| §1.6, element names in another case | Closed: `"principal"` gives `unread-document`. |
| §1.7, a raw `;` | Closed (read, plus `read/hostile.test.ts`). |
| §2, secret members | Closed by reading `hostile.test.ts` and C69. Not probed again. |
| §3.1–§3.5, accounts, owners, grantees, targets | Closed: `s3BucketOwner` and `TargetLocations` `Accounts` are read, a destination with no owner gets `no-bucket-owner`, named grantees are found, job and command S3 URIs are bucket targets, and `StartAutomationExecution` lists `ssm.run` once. |
| §4, a declared header that is no member of the operation | Closed: `x-amz-acl` on `UploadPart` and `x-amz-rename-source` on `PutObject` are refused as `unknown-member`. |
| §5.1, the every-operation test | Closed: it now fills every member as well (`fullFill`). |

## Scope left out on purpose

- `proxy/` code. I read only `render-model.js` and `aws_floor.json`, for §2.1 and §3.
- C70: 15 pending approvals per AWS agent.
- 5c.
- The CLI commands that stay GitHub's (C77).
- The UI components and the browser tests.
- How complete the effective diff's sampling is (`policy-diff.ts`): I read it and found no missed cell. I did not search it exhaustively.
- The begin-time render model that adds the store's context lines after C77's check: that affects only whether an approval can be opened, not whether a call is allowed.
