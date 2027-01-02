# Use AWS credentials with AI coding agents through scro

Store one long-term IAM user access key pair (`AKIA…`) in scro's vault under
the `aws` preset. Your agent's machine holds placeholder `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` values, and scro's proxy process signs each allowed
AWS request with SigV4 after the `aws` gate decides it. Temporary `ASIA` keys
are refused at storage time.

## Supported AWS services

The `aws` preset covers:

- **IAM** (`iam.amazonaws.com`) and **STS** (`sts.{r}.amazonaws.com`)
- **Bedrock** (`bedrock-runtime.{r}.amazonaws.com`, `bedrock.{r}.amazonaws.com`)
- **Secrets Manager** (`secretsmanager.{r}.amazonaws.com`)
- **Systems Manager / SSM** (`ssm.{r}.amazonaws.com`)
- **EC2** (`ec2.{r}.amazonaws.com`) and **Service Quotas** (`servicequotas.{r}.amazonaws.com`)
- **S3** (`s3.{r}.amazonaws.com`, plus `s3.amazonaws.com` with `us-east-1`, and
  optional virtual-hosted `{b}.s3.{r}.amazonaws.com` and `{b}.s3.amazonaws.com`
  entries)

The preset denies `/model/*/invoke-with-bidirectional-stream` on Bedrock
runtime because its event stream cannot be signed by the proxy process.

## Set up the machine

The env file written for an `aws` credential sets `AWS_CA_BUNDLE`,
`AWS_DEFAULT_REGION`, `AWS_REGION`,
`AWS_REQUEST_CHECKSUM_CALCULATION=when_required`, and
`AWS_STS_REGIONAL_ENDPOINTS=regional`.

Once the credential is in the vault, run `scro setup aws` on each machine:

```sh
scro setup aws
```

Because `botocore` addresses S3 buckets by virtual host by default and the
allowlist has no wildcard hosts, `scro setup aws` writes S3 path-style
addressing to `AWS_CONFIG_FILE` or `~/.aws/config` (for `[default]` and the
profile in `AWS_DEFAULT_PROFILE` or `AWS_PROFILE`):

```ini
[default]
s3 =
    addressing_style = path
```

It also offers an optional managed `aws` shim (`--shim`, `--no-shim`,
`--remove`, and `--dir DIR`). Bare noninteractive runs update only the AWS
config file.

## Default policy and mint guard

- **Allow:** list and describe reads, and Bedrock inference.
- **Ask:** data reads (S3 objects, secret and parameter values, Bedrock calls
  that read an S3 object) and writes.
- **Deny:** running commands on nodes through SSM unless a signed rule allows
  named documents and instances, and any operation not named in the pinned
  service models.
- **Locked:** minting keys or session credentials (`iam:CreateAccessKey`,
  `sts:AssumeRole*`, `sts:Get*Token`, and related actions) and granting IAM
  permissions.

As a backstop behind the gate, the proxy process's **mint guard** withholds
any IAM, STS, or SSM response whose body carries a new credential. You should
also attach the IAM policy backstop shown in
[Running the preset `aws`](../../proxy/docs/deploy.md#running-the-preset-aws)
and keep NTP synchronized on the scro VM (SigV4 requires clocks within five
minutes).

## How `ScroApprovalPending` works (no hold)

Unlike GitHub, the `aws` gate **never holds** an asked request. It returns
`ScroApprovalPending` immediately, and AWS SDKs do not retry it:

```console
$ aws secretsmanager get-secret-value --secret-id example-secret
An error occurred (ScroApprovalPending) when calling the GetSecretValue operation: scro: secret.read (secretsmanager:GetSecretValue) on secret example-secret is waiting for approval (approval apr_…)
```

1. Run `scro approval wait apr_…`.
2. After approval, run the exact same AWS command again within 15 minutes.

A grant on an S3 upload covers a file the CLI sends in parts. Each part spends
one use, and so do starting and completing the upload. The CLI sends 8 MiB
parts, so a 100 MiB file needs 15 uses: pick enough when you approve. For large
files, set a larger `multipart_chunksize` in the AWS config file, or raise the
cap of `object.put` on the policy page.

For a grant on an S3 object, scro first confirms that your account owns the
bucket, so give the stored key `s3:GetBucketAcl` on the buckets agents use.
Without that permission, only a request that names the owner with
`--expected-bucket-owner` can get a grant.
A grant on an EC2 request covers only the same request with the same settings.

A denied request fails with `AccessDenied` or `AccessDeniedException` and a
message starting with `scro:`. Do not retry a denied request unchanged. For
some requests, such as bucket policy changes, scro reads the current AWS
state before asking; if that lookup fails or the resource changes before the
retry, scro denies the request with a message saying why.

## Using a second AWS key

Request a second key under distinct placeholder names so scro can select it by
access key ID:

```sh
scro key request aws --env DEPLOY_AWS_ACCESS_KEY_ID --env DEPLOY_AWS_SECRET_ACCESS_KEY
```

Pass the alternate names explicitly inside `scro run` and invoke the real
`aws` binary so a managed shim does not reload the default env names:

```sh
scro run -- sh -c 'AWS_ACCESS_KEY_ID="${DEPLOY_AWS_ACCESS_KEY_ID:?}" \
  AWS_SECRET_ACCESS_KEY="${DEPLOY_AWS_SECRET_ACCESS_KEY:?}" \
  exec /path/to/real/aws sts get-caller-identity'
```

If two vaulted AWS keys share placeholder names, give one its own names with
`scro key names`.
