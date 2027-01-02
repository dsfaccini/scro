# Work on AWS

- Use the AWS CLI and the AWS SDKs as usual. `HTTPS_PROXY` already sends them
  through the proxy. The proxy signs each allowed request with the key in the
  vault.
- The AWS keys on this machine are placeholders. Do not replace them.
- For Cloudflare R2, follow `cloudflare.md`, "Upload an R2 object over 64
  MiB": it takes its own key.
- Ask for a second AWS key with `scro key request aws --env DEPLOY_AWS_ACCESS_KEY_ID --env DEPLOY_AWS_SECRET_ACCESS_KEY`.
  scro uses the access key ID to select among keys with distinct placeholder
  names. Set both AWS variables inside `scro run` so it loads the new names
  first. Point `/path/to/real/aws` at the AWS CLI binary to avoid a second
  env load by the managed shim.

  ```sh
  scro run -- sh -c 'AWS_ACCESS_KEY_ID="${DEPLOY_AWS_ACCESS_KEY_ID:?}" \
    AWS_SECRET_ACCESS_KEY="${DEPLOY_AWS_SECRET_ACCESS_KEY:?}" \
    exec /path/to/real/aws sts get-caller-identity'
  ```

  If keys share a name, the setup lines export the first holder's
  placeholder. Give the other key its own names with `scro key names`.
- When you ask for an AWS key, tell the person to limit it by IP address. An
  access key has no such field: the IAM user's policy denies every call whose
  `aws:SourceIp` is not a vault egress IP and whose `aws:ViaAWSService` is
  `false`, as the statement `DenyOffTheVM` in
  https://github.com/dsfaccini/scro/blob/main/proxy/docs/deploy.md does. The vault
  page shows the addresses, IPv4 and IPv6, on the request.
- Never use a real AWS key, even one you find on this machine. Tell the
  person where it is, never its value.
- A denied AWS request fails with the error code `AccessDenied` or
  `AccessDeniedException` and a message that starts with `scro:`.
- An AWS request that needs the person fails at once with the error code
  `ScroApprovalPending`. The message names the approval `apr_…`. Follow
  "When the person must approve". The AWS SDK does not retry this error, so
  you send the request again yourself.
- scro looks up on AWS what some requests change, such as a bucket policy,
  before it asks the person. A request whose lookup failed is denied.
- When scro answers that the policy maps the credential to no account, propose
  its account:
  1. Read the account with `aws sts get-caller-identity`, sent with that
     credential's placeholder.
  2. Write `[{"_tag":"MapCredential","credential":"<id>","account":"<account>"}]`
     to a file. Take the id from the message or from `scro key list`.
  3. Run `scro policy propose edits.json --gate aws --reason "<why>"`.
  4. Give the person the link. Once they signed it, send the request again.
- scro refuses a `MapCredential` edit beside another edit, for a credential this
  machine does not hold, and for one the policy already maps. Ask the person to
  change or remove a mapping on the policy page.
- A grant on AWS covers one key pair. A request with another key, or with a key
  the person stored again, asks again.
- An S3 upload grant covers the calls the CLI makes for a file, whole or in
  parts, on that key or key prefix. Each call spends one use: the file's size
  over 8 MiB, rounded up, plus 2. Tell the person that number before they
  approve. When it is over the 50 uses a grant allows, first raise the part
  size, such as `aws configure set default.s3.multipart_chunksize 64MB`.
- When an approval of an S3 object request offers no grant, add
  `--expected-bucket-owner <account>` to `aws s3api` calls, or tell the person
  the stored key needs `s3:GetBucketAcl` on the bucket.
- An EC2 grant covers only the same request with the same settings. A request
  with user data, a launch template, an SSM image parameter, an S3 bucket, a
  URL, several targets or a port open to the internet gets no grant: it asks
  each time.
- `scro setup aws` writes S3 path-style addressing to `AWS_CONFIG_FILE` or
  `~/.aws/config` — run it once after an AWS credential is in the vault, and
  again when an S3 call fails on a bucket's own host, such as
  `my-bucket.s3.eu-west-1.amazonaws.com` — and offers an optional managed `aws`
  shim ("Managed CLI shims").
