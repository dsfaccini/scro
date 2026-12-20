# spar-14: the gate's AWS work after spar-13

Reviewed at `origin/main` `0a1a47e`, by decision entry:

- C82, `fb9db01`: the 5c joint e2e's two product fixes, `user-agent` out of the retry digest and the ask refusal that names each action (`authorize/flow.ts`, `aws/intent.ts` `awsRetryRequest`);
- C83, `7ab392d`: the spar-13 fixes (`aws/grant.ts` `awsFactsCovered`, `aws/classify/index.ts`, `aws/policy.ts`, `render-model.ts`, `aws/lookup.ts`, `approval.ts` `retryDigest`);
- C85, `01e5d90`: credential stamps (`aws/account-check.ts`, `apps/web/src/server/aws/account-checks.ts`, migration `0024_account_checks`, `ServedGate.policyFor` in `flow.ts`);
- C84, C86 and C87, `e624bd8`, `6f587d9` and the proxy's `51f6133`: the body HMAC (`authorize-request.ts` `bodyHmac`, `intent-schema.ts`, `crypto.ts` `retryKey` and `bodyKey`, migration `0025_body_hmac`).

spar-13 is `docs/reviews/spar-13-aws-gate-steps-6-10.md`. The design is `gate/docs/design/aws-gate.md`.

"Verified" means one of these, done this session:

- run in a scratch extract of `0a1a47e` (`git archive`, then `bun install --frozen-lockfile`). The core AWS suites and the web `aws`, `authorize` and `vault` suites pass there. Probes are vitest files: the core ones call `classifyAwsCall`, `evaluateAws`, `awsGrantCovers`, `gatherAwsIntent` and `awsRecheckDifference`; the web ones drive `handlerFor(testAwsGate)`, the policy page and the vault page's `approve` through `test/harness.ts`, with `testAws` answering each lookup;
- read in the code;
- read in botocore's models (the SSM model of the AWS CLI installed on this machine, `awscli/botocore/data/ssm/2014-11-06/service-2.json`).

"Inference" marks claims not checked. No request reached AWS. The probes are not committed. They sit in the scratch extract, `<scratchpad>/cram14/`:

- `gate/packages/core/src/aws/spar14.probe.test.ts`;
- `gate/apps/web/src/server/aws/spar14.probe.test.ts`;
- `gate/packages/core/src/aws/spar13.probe.test.ts`, spar-13's probes re-run, with `credential_stamps` added to the one authorize call that now needs it.

## 1. The spar-13 findings

Every spar-13 finding is closed. spar-13's probes, re-run unchanged but for the stamp, now print the closed outcome for each.

| spar-13 | Closed by | How it was checked |
| --- | --- | --- |
| §1.1 a grant ignores facts | C83 `awsFactsCovered` | spar-13 probe: decrypted read, replacing put and versioned delete are each no longer covered. §2.2 below is a fact that still escapes. |
| §1.2 a selector beside a named instance | C83 `selectorKinds` | spar-13 probe: `InstanceIds` beside `Targets` under an `allow` on `i-dev*` is now `deny`, and `ruleFacts` lists `instance` as unknown |
| §1.3 replication to another account's bucket | C83 `bucketOwnerOf` | spar-13 probe: `bucket.export_write` is `ask`, `bucketOwner` `differs` |
| §1.4 IAM ARN resource case | C83 `resourceMatches` | spar-13 probe: a resource-only deny on `role/admin*` now denies `role/Admin` |
| §2 render-model gate binding | C79, C83 `changeGateProblem` | read: the change and `base.change` must name the model's gate, or name none for GitHub's |
| §3.1 passed role in another account | C83 | spar-13 probe: no lookup is sent; read: the lookup fails before the fetch |
| §3.2 S3 lookups without an expected owner | C80, C83 `expectedOwner` | read: every `s3Read` sends `expectedBucketOwner`, and fails for an unmapped credential |
| §3.3 the account checked only at signing | C85 | §3 below |
| §4 retry digest as a plain hash of a secret | C83, C86 | read: `retryDigest` and `requestFingerprint` are HMAC-SHA-256 under `retryKey`; the intent no longer carries the digest. The spar-13 probe still prints `{"SecretId":"prod/db","SecretString":"hunter2"}` as the retry body, which is now only HMAC input. §4.1 below is a body hash that is still stored unkeyed. |
| §5.1 the policy diff test never ran the diff | C83 | read: "agrees with the evaluator" now calls `awsPolicyDiff` and checks each `ssm.run` cell against the evaluator |
| §5.2 selector tests alone | C83 | read: `hostile.test.ts` and `policy.test.ts` cover a selector beside a named instance |
| §5.3 the fake proxy reads no shared data | C83 | read: `fake-aws-proxy.ts` reads `aws_floor.json` and the shipped fetch lists |
| §5.4 no test that a grant refuses other facts | C83 | read: `grant.test.ts` has decrypt, replace and version cases |

## 2. Calls allowed beyond what was signed

1. **An approval outlives a key pair re-sealed in another account.**
   - **Verified by probe** (web): the person signs the policy mapping `aws-main` to `123456789012`. The agent sends `bedrock CreateProvisionedModelThroughput`, which asks. The intent signs `"credential":{"account":"123456789012"}`, and the person approves it. Then the key pair is sealed again, and STS names `999999999999` for the new stamp. The retry is checked inline, as C85 intends, and the candidate is unmapped. The approval still **allows** the retry.
   - **Verified** (read): `consumeApproved` compares only `intentCredential(record.intent)` with the credential id, and the fingerprint is keyed by the credential id, not its stamp. The re-check compares each target's text, which holds an account only when the target has one. A foundation model's account is unknown both before and after, so `awsRecheckDifference` finds no difference (core probe). A secret read's target takes the credential's account, so it does differ.
   - **Verified** (read): grants do not have this gap. `awsGrantCovers` requires `scope.account` to equal the call's `credentialAccount`, which is `undefined` once unmapped.
   - **Inference:** the window is one approval's retry window, and only the person re-seals a key pair, so this is the person racing their own Replace. It still crosses what C85 sets out to stop: a call reaching an account the person never approved it for. Here the call is a spend commitment.
   - **Fix:** make `consumeApproved` also require the intent's `credential.account` to equal the account the call's policy maps, with none on either side counting as a mismatch.

2. **A grant from a narrowed parameter read covers the whole path.**
   - **Verified by probe** (core):
     - an `exact` grant comes from `GetParametersByPath` with `{"Path":"/app","Recursive":false,"WithDecryption":true,"ParameterFilters":[{"Key":"Type","Option":"Equals","Values":["String"]}]}`;
     - it covers `{"Path":"/app","Recursive":true,"WithDecryption":true}`;
     - both calls give target `parameter: /app/*` and equal facts.
   - **Verified** (botocore model): `Type`, `KeyId` and `Label` are supported filter keys for `GetParametersByPath`.
   - **Inference:** a person who approves reading the plain `String` parameters one level under `/app` does not expect to grant, for 20 uses, decrypted reads of every `SecureString` below it. The intent shows `Recursive` and `ParameterFilters` as member facts, but the grant does not keep them. `awsGrantWidthIssue` refuses a target named `*`, but not a set name like `/app/*`.
   - **Fix:** give no grant to a target that names a set (a name ending in `*`), as for `*`. Or add `Recursive` and the canonical `ParameterFilters` to `AwsActionFacts`, so `awsFactsCovered` requires them equal.

3. **A parameter version or label selector slips past a deny on the name.** This is older classifier behavior, found while probing §2.2.
   - **Verified** (botocore model): `GetParameter`'s `Name` takes `"name:label"` and `"name:version"`.
   - **Verified by probe** (core): under an `allow` on `parameter: /app/*` and a `deny` on `parameter: /app/db`:
     - `GetParameter {"Name":"/app/db"}` is denied;
     - `{"Name":"/app/db:1"}` gets target `/app/db:1` and is **allowed**.
   - **Inference:** a deny on `/app/db*` would catch it, but a person writes the name they mean. `GetParameters`' names take the same path.
   - **Fix:** split the selector off the target name, since SSM names cannot hold a `:` outside an ARN. Keep the selector as a fact, as `versionId` is kept, so a grant still requires it equal.

Where I found no gap:

- **`awsFactsCovered`.** It holds the two narrowing facts apart and compares the rest by canonical JSON, so a fact the classifier gains later fails closed.
  - `versionId` is read beside every S3 `Key`, a copy source's included. A copy source's `versionId` is kept as sent, so another spelling of the same version asks, which fails closed.
  - ACL and Object Lock members on a put add their own actions, which a put grant does not cover.
- **Selectors.** `selectorKinds` marks every action of the request, and `awsGrantWidthIssue` gives none of them a grant.
- **IAM ARNs.** `resourceMatches` folds only the name of an IAM ARN in an `allow`. The account and path still match exactly there, and in any case in `ask` or `deny`.

## 3. Credential stamps (C85)

1. **The first call's region becomes the record's region, when a mapping has no record.**
   - **Verified by probe** (web):
     - the policy is signed, then `account_checks` is emptied, as for a mapping signed before C85, since `0024` starts the table empty;
     - STS answers only in `us-east-1`, as for a credential whose hosts name only `sts.us-east-1`;
     - the first call goes to Secrets Manager in `eu-west-1`, and its check fails. The record becomes `Failed` with `"region":"eu-west-1"`;
     - two later calls in `us-east-1` each check `sts.eu-west-1` again, and fail.
   - **Verified** (read): `mapped` takes `state?.region ?? call.signing?.region`, and both events keep the region they were checked in, so a record never leaves its first region while its checks fail.
   - **Verified by probe:** the policy page's `checkDraft` on the same map sends no check, since it checks only entries the policy in force does not hold.
   - **Effect:** the credential stays unmapped (fail closed) until the person signs a version without the entry and then one with it. Meanwhile every call pays a failed check. The agent picks the first call's region through the host it calls, among the credential's hosts.
   - **Fix:** do not keep the region of a check that failed on a record that had none. Or fall back to the call's region when the record's region fails. Or let the policy page check an entry in force whose record does not read its current stamp.

2. **Each call re-runs the check until it succeeds, with no single flight and no backoff.**
   - **Verified by probe** (web): five concurrent calls with a stamp whose check fails send five `GetCallerIdentity` fetches.
   - **Verified** (read): `awsPolicyForCall` runs before classification for every call that has a mapped candidate, so a plain `read`, which needs no account, also waits for the check. Each check is bounded at 10 s (`accountCheckTimeout`).
   - **Inference:** while STS is slow or unreachable, every agent call is delayed by up to 10 s and makes its own STS call. The outcome stays fail closed.
   - **Fix:**
     - share one in-flight check per credential and stamp;
     - after a `Failed`, leave the candidate unmapped without fetching for a short backoff;
     - optionally, check only when the decision could depend on the account.

3. **A lookup accepts an answer signed with another key pair than the call's.**
   - **Verified by probe** (web): the call carries stamp `5a…`, and the `GetBucketPolicy` lookup is answered with stamp `7c…`. The gate opens the approval with that answer's document.
   - **Verified** (read): `lookup.ts` `send` passes the answer's stamp along, and only `awsCallerAccount` reads it. The proxy's fetch opens the credential's record afresh (`fetch.go`, "the stamp of the record just opened"). So a Replace between the authorize call and a lookup gives the approval, and the re-check, documents read in the new key pair's account.
   - **Inference:** this needs a Replace during one call, and AWS asks never hold (`holdMillis` 0). The narrowest case is a re-check before an approval is consumed, which would then compare against the other account's documents.
   - **Fix:** carry the call's stamp for the credential into the resolver, and fail a lookup whose answer names another one.

Where I found no gap:

- **The authorize-to-sign race.** The proxy signs with the record whose stamp it sent. Verified (read): `terminated.go` `serveCredentialed` takes the stamps from the candidates it later attaches, and `OpenSecret` opens that same in-memory record.
- **The record's transitions.**
  - A stamp already `Read` cannot be read in another account, nor fail. A refused transition leaves the candidate unmapped.
  - A concurrent failure after a read of the same stamp is refused, and the read stands.
  - A stale stamp's check can overwrite a newer one's record. That costs one more check, never a mapping.
- **The policy page's reads.** It records what STS named, for drafts it refuses too. A record states only which account a stamp was read in; the mapping still comes from the signed policy.
- **`policyFor`.** It removes the map entry before classification, evaluation, grants, lookups and the intent's `credential.account`.
  - The vault page's grant offer and `checkedGrant` read the policy in force, but they build the scope from the signed intent's account, and a grant only covers a call whose account equals it.
  - Approvals are the account-dependent path it misses (§2.1).
- **Rules with no `account`.** By design, they still match after a key pair moves to another account, since `scopeMatches` treats an absent pattern as `*`. C85 stops only rules scoped to an account. I note it because a person may read "the credential is unmapped" as "nothing allows it".

## 4. Body hashes (C84, C86, C87)

1. **An S3 write's checksum or `Content-MD5` is stored in the intent in clear.**
   - **Verified by probe** (core): a `PutObject` of `AWS_SECRET_ACCESS_KEY=hunter2\n` with `x-amz-checksum-sha256` set to the base64 SHA-256 of that body. `gatherAwsIntent` gives the fact `member:ChecksumSHA256` with that digest.
   - **Verified** (read):
     - `proxy/docs/testdata/aws_headers.json` declares `content-md5` and every `x-amz-checksum-*`, so the proxy forwards them to the gate;
     - `carried` in `aws/intent.ts` shows every member not on `secret-members.ts`, and no checksum member is on it;
     - the intent is stored with the approval and shown on the approval page.
   - **Inference:**
     - under `AWS_REQUEST_CHECKSUM_CALCULATION=when_required`, which the `aws` preset's setup lines set, botocore sends no checksum on `PutObject` by default;
     - a client that sends `Content-MD5` or a checksum header stores a plain hash of the object, against C86's "nothing the gate stores is an unkeyed hash of a body". `aws s3api put-object --content-md5` sends one, and SDKs that add `Content-MD5` by default do too;
     - `UploadPart`'s checksums take the same path.
   - **Fix:** put `ContentMD5` and the `Checksum*` members of the S3 writes on `secret-members.ts`, so the intent keeps only their byte length. Or show them as the body HMAC is shown.

Where I found no gap:

- **The keys.**
  - `retryKey` and `bodyKey` are HMACs of distinct labels under the seam secret, and they never reach the database.
  - With no seam secret, the ask path denies 503 before it fingerprints. The GitHub dry run fails with 503 too.
  - The fingerprint, the retry digest and the intent's `bodyHmac` are keyed, and so are the approve audit row's `signedBodyHmac` and `requestBodyHmac`.
  - `user-agent` leaving the retry digest (C82) widens what a retry may vary only by a header the client controls and AWS does not authorize on.
- **What is left.** `request_hash` and the dry run's `bodySha256` stay in transit. The decision audit rows hold method, path, actions and reason, not a body hash.
- **The one-time residue.** Rows written before C86 keep their plain values, as C86 says.
  - The `fingerprint` column of those approvals is not signed, and the migration could clear it.
  - AWS approvals before C86 exist only in test deployments, since the live smoke is still ahead (Inference, from `7cc42bc`'s handoff).

## 5. Migration 0025 and approvals in flight

- **Verified** (read):
  - `sqlite.ts` runs every migration when the layer is built, before the server answers.
  - `0025` writes an `approval.expire` audit row, then expires every `pending` or `approved` approval whose intent has no `request.bodyHmac`, in the one `approvals` table every gate shares.
  - A vault ceremony begun before the deploy is refused at `approval.finish`, since the approval is no longer `Pending`.
  - An old approval's fingerprint is unkeyed, so no new call's fingerprint finds it to join. Were one found, `withRequestBodyHmac` fails on its shape, so a join never crosses the two shapes.
  - Grants hold no body hash, so they stay.
- **Inference:** an approval created in flight needs a gate process older than C86 writing to the database after the migration. That takes two gate processes on one SQLite file, which the single-process deploy does not run.
- **Related, from C83:** an AWS grant stored before C83 has no `facts`, so `AwsGrantScope` no longer decodes it. `grant-store.ts` `toGrant` then fails with `orDie`, which fails every AWS ask of that agent and the grants listing until the grant expires, at most 60 minutes. This is fail closed. **Inference:** no deployment holds such a grant, for the reason in §4.

## Scope left out on purpose

- The proxy's code, apart from the stamp paths in `terminated.go`, `fetch.go` and `records.go`, read for §3.3 and the authorize-to-sign race, and `aws_headers.json` for §4.1.
- The deploy order between the proxy's step 3 (C87) and the gate's step 2 (C86).
- The e2e harness (`gate/e2e/src/aws.test.ts`, `vault-actions.ts`) beyond the two product fixes C82 names.
- The GitHub gate's intents, beyond the shared `bodyHmac` and fingerprint code.
- C70, 5c's fake AWS, and the CLI.
