# The fake AWS

The test upstream of the 5c joint e2e (`proxy/docs/design/aws-proxy.md` §13,
`gate/docs/design/aws-gate.md` §10). It serves the AWS hosts the scenarios
use over HTTPS on loopback, checks each request's SigV4 signature with
botocore's own signer, answers from `src/fake_aws/world.json`, and records
every request it receives. Every key and value it holds is fake.

This uv project is also the clients' environment: botocore 1.43.123 and
boto3 1.43.123 (the pin of `proxy/docs/testdata/sigv4.json`), and awscli
1.46.2, which runs its own vendored botocore 1.43.62 (C78).

## Start it

```sh
uv sync --locked --directory proxy/e2e/fake-aws    # once: .venv with fake-aws, aws, python
proxy/e2e/fake-aws/.venv/bin/fake-aws --dir "$work/aws" [--port N]
```

It reads no environment variables. `--dir` takes the certificates, the
request log and `ready.json`; `--port` defaults to a free one. When it
listens, it writes `ready.json` (atomically) and prints the same JSON as one
line on stdout:

```json
{"address": "127.0.0.1:40123", "ca_pem": "…/upstream-ca.pem", "hosts": ["bedrock-runtime.us-east-1.amazonaws.com", …],
 "test_upstream": "bedrock-runtime.us-east-1.amazonaws.com=127.0.0.1:40123,…", "requests": "…/requests.jsonl",
 "world": "…/src/fake_aws/world.json"}
```

Start the test build with `SCRO_PROXY_TEST_UPSTREAM` set to `test_upstream`
and `SCRO_PROXY_TEST_UPSTREAM_CA` to `ca_pem` (`proxy/agent_docs/local-e2e.md`);
when the GitHub fake runs too, add its hosts to the list and put both CAs in
one PEM file, which the test build reads whole. The read-through
fetch dials through the same hooks, so the lookups of `aws-gate.md` §8 reach
the fake too. `SIGTERM` stops it with exit 0.

**Hosts** (`src/fake_aws/hosts.py`): the sigv4 host table's rows in
`us-east-1`, `bedrock-runtime`, `bedrock`, `sts`, `secretsmanager`, `ssm` and
`s3`, each `.us-east-1.amazonaws.com`, plus `iam.amazonaws.com`,
`sts.amazonaws.com` and `s3.amazonaws.com`. S3 is path style only, as
`scro setup aws` configures clients; no bucket host is served.

**The vaulted credential** is `world.json`'s `access_key_id` and
`secret_access_key`, stored as `{access_key_id}:{secret_access_key}` with the
preset `aws`. The agent's client keeps the placeholder `scro` keys of the setup
lines; the fake accepts only the vaulted pair and `other_account`'s, so a
request it verified was signed by the proxy.

**The other account** is `world.json`'s `other_account`: account
`210987654321` and its own key pair, for a credential replaced by one from
another account. With that pair, `GetCallerIdentity` answers
`other_account`'s caller and account, and every other call gets `403`,
`AccessDenied` (`AccessDeniedException` on JSON and Bedrock): the world's
resources are all its `account`'s.

## The signature check

`src/fake_aws/verify.py` keeps the headers the request's `SignedHeaders`
names, signs the request with botocore's `SigV4Auth` (`S3SigV4Auth` on S3) at
its own `X-Amz-Date`, with the signing name and region of the host's row, and
compares. Never the proxy's Go signer. It also refuses what AWS refuses. A
rejected request gets AWS's error shape for its protocol, and its record names
the reason:

| Reason | What | Query (IAM, STS) | JSON (Secrets Manager, SSM) | rest-json (Bedrock) | S3 |
|---|---|---|---|---|---|
| `missing` | no `Authorization` | 403 `MissingAuthenticationToken` | 400 `MissingAuthenticationTokenException` | 403 `MissingAuthenticationTokenException` | 403 `AccessDenied` |
| `query_auth` | a presigned URL, SigV4 or SigV2 | 403 `SignatureDoesNotMatch` | 400 `InvalidSignatureException` | 403 `InvalidSignatureException` | 403 `AccessDenied` |
| `unknown_key` | neither the vaulted key id nor `other_account`'s | 403 `InvalidClientTokenId` | 400 `UnrecognizedClientException` | 403 `UnrecognizedClientException` | 403 `InvalidAccessKeyId` |
| `skewed` | `X-Amz-Date` over 15 minutes off | as `signature` | as `signature` | as `signature` | 403 `RequestTimeTooSkewed` |
| `payload_hash` | `x-amz-content-sha256` not the body's, or absent on S3 | as `signature` | as `signature` | as `signature` | 400 `XAmzContentSHA256Mismatch` |
| `malformed`, `date`, `scope`, `unsigned_header`, `signed_headers`, `signature` | an `Authorization` botocore would not write; no signed `X-Amz-Date`; another date, region or service in the scope; an `x-amz-*` header or `Host` left unsigned; another header list; another signature | 403 `SignatureDoesNotMatch` | 400 `InvalidSignatureException` | 403 `InvalidSignatureException` | 403 `SignatureDoesNotMatch` |

## What a scenario reads

`requests.jsonl` gets one line per request, written before the answer is
sent, so it is complete once the client has its answer:

```json
{"host": "s3.us-east-1.amazonaws.com", "method": "GET", "path": "/scro-e2e-bare", "operation": "s3:GetBucketPolicy", "verified": true, "reason": null, "account": "123456789012", "status": 404}
```

- `path` is as sent, still percent-encoded, without the query.
- `operation` is `{service model}:{Operation}`, or `null` when the fake cannot
  name it (an S3 subresource it does not know, another rest-json route).
- `reason` is `null` when `verified`, else one from the table above; `host`
  for a Host the fake does not serve (`421`).
- `account` is the account whose key pair signed a verified request, else
  `null`.
- No header value and no body is recorded.

"Upstream never reached": no line for that host and operation after the
scenario's start (count the lines first). "Reached once": exactly one, with
`verified: true`.

## Canned answers

From `world.json`: account `123456789012`, region `us-east-1`. A request the
fake verified but has no answer for gets `501 NotImplemented` in its
protocol's shape, and its record still names the operation where it can.

| Service | Operations | World |
|---|---|---|
| IAM | `ListRoles`, `GetRole`, `ListAttachedRolePolicies`, `ListRolePolicies`, `GetRolePolicy`, `GetUserPolicy`, `GetGroupPolicy`, `GetPolicy`, `GetPolicyVersion`, `CreateAccessKey` | role `scro-e2e-bedrock-role` (trusts `bedrock.amazonaws.com`); user `scro-e2e`, group `scro-e2e-group`, each with one inline policy; managed `…:policy/scro-e2e-allow` (v1) and `…:policy/scro-e2e-deny` (v2 holds a `Deny`). Policy documents are URL-encoded, as IAM serves them. `NoSuchEntity` (404) for any other name |
| STS | `GetCallerIdentity`, `AssumeRole` | caller `arn:aws:iam::123456789012:user/scro-e2e` |
| Bedrock | `ListFoundationModels`, `GetModelInvocationLoggingConfiguration`, `CreateModelCustomizationJob` (201) | two models; logging to `scro-e2e-bucket` |
| Bedrock runtime | `Converse`, by model id or by `inference_profile_arn` | answers `converse_text` |
| S3 | `ListBuckets`, `GetBucketPolicy`, `PutBucketPolicy`, `GetBucketAcl`, `GetObjectAcl`, `GetPublicAccessBlock`, `GetBucketOwnershipControls`, `ListObjectsV2`, `HeadBucket`, `PutObject`, `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `GetObject`, `HeadObject`, `CopyObject`, `DeleteObject` | `scro-e2e-bucket` has a policy, a public access block, `BucketOwnerEnforced` and `hello.txt`; `scro-e2e-bare` has none of the three: `NoSuchBucketPolicy`, `NoSuchPublicAccessBlockConfiguration`, `OwnershipControlsNotFoundError` (404 each); any other bucket, `scro-e2e-missing` for one, is `NoSuchBucket` (404). Objects and bucket policies written are kept until the process ends |
| Secrets Manager | `GetSecretValue`, `GetResourcePolicy` | `scro-e2e-secret` (with a resource policy) and `scro-e2e-secret-no-policy`, by name or ARN; `ResourceNotFoundException` otherwise |
| SSM | `GetParameter`, `SendCommand` | `/scro-e2e/db-password`; `SendCommand` echoes its document and instances; `ParameterNotFound` otherwise |

**Expected bucket owner.** Every bucket is the world's `account`, the one
`GetCallerIdentity` answers. A request on a bucket whose
`x-amz-expected-bucket-owner` names another account gets `403 AccessDenied`,
as S3 answers it; its record is verified, with status 403. The header counts
only signed: one added after signing is the `unsigned_header` rejection.

**Mint guard markers** (`proxy/docs/testdata/aws_floor.json`) are in the
answers to `CreateAccessKey` (`SecretAccessKey`), `AssumeRole`
(`SecretAccessKey`, `SessionToken`), and every role under
`mint_guard_path_prefix`: `GetRole` of `scro-e2e-minted-role`, and `ListRoles`
with that `PathPrefix`, carry a `SecretAccessKey` element. `ListRoles`
without that prefix leaves those roles out, so a plain `aws iam list-roles`
passes the guard. The values are `world.json`'s `minted`.

Not served: other regions, bucket hosts, event streams (`ConverseStream`,
`InvokeModelWithResponseStream`, the bidirectional stream: `501`) and
presigned URLs (`query_auth`).

## Self-test

`make fake-aws` in `proxy/`, which proxy CI's `e2e` job runs:
`tests/test_fake.py`, straight to the fake with no proxy. boto3 and the AWS
CLI's botocore each call every canned answer and must parse it to
`world.json`'s values, with one verified record per call; eight `aws`
commands and a `Converse` by profile ARN run through the CLI's own driver;
`other_account`'s pair learns its caller and is denied the rest; a
tampered signature on each protocol, a wrong secret, an unknown key, no
signature, a body or header changed after signing, a skewed date, a wrong
scope and a presigned URL are each rejected and recorded; each S3
configuration read with another expected bucket owner gets `AccessDenied`;
and the check accepts every request of `sigv4.json` and rejects each with
its signature changed. `tests/direct.py` routes a client's connections to the fake by host
name, so TLS still checks the name against the fake's CA.
