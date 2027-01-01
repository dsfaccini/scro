# AWS through the proxy process: the proxy half of phase 5

**Status: 5b built on the proxy side; 5c built (C78, C82); the live smoke (step 9) is next.** Phase 5 of `gate/docs/design/scro.md` §14, proxy side. The gate
half is `gate/docs/design/aws-gate.md`; section 10 answers its §9 item by
item. Revised after spar's joint review,
`docs/reviews/spar-11-aws.md` (`b458f79`), whose technical answers the gate
PM accepted (its §3), and aligned with the gate half's answer to it
(`23718cb`). This doc takes over from `sigv4.md`, whose verified
facts stand unless a section here says otherwise. Terms are in
`../../../GLOSSARY.md`; section 2 lists the two this doc added. The decisions this
doc would take are listed in section 15. C31 holds the product owner's
answers to its open questions; section 16 keeps what is still open.

"Verified" means one of: read in this repo; read in botocore 1.42.63 or run
against it with boto3 1.42.63 and s3transfer 0.16.0 under a
pydantic-ai dev environment, through a `before-send` handler that answers
locally and never reaches AWS; read in the data files of botocore 1.43.123,
the version `aws-gate.md` pins, from a local install; run in Go's standard
library; or read this session on the linked AWS page or in AWS's service
reference v1. Paths starting `botocore/` or `s3transfer/` are in those
packages. "Inference" marks the rest.

## Summary

1. **One table decides what the proxy signs.** The sigv4 host table holds
   exactly the hosts of `aws-gate.md` §1. For each host it gives the service
   model, the signing name, the region and the protocol. A host outside it is
   never signed for, and a credential on a host inside it carries the AWS
   gate. The Bedrock runtime is one of those hosts.
2. **The proxy signs after the gate allows.** It drops whatever the client
   signed and signs the bytes it is about to send, with its own clock and
   `hex(SHA-256(body))` as the payload hash. S3 gets its own canonical path
   rule and `x-amz-content-sha256`. `UNSIGNED-PAYLOAD` and the `aws-chunked`
   framings are never used.
3. **Refused before the gate sees anything:** query authentication
   (presigned URLs), `aws-chunked` bodies, a request `content-encoding` on
   every table host but S3, `smithy-protocol`, `x-amz-target` off a `json`
   row, CBOR `Accept` media ranges on any table host, CBOR `Content-Type` off
   S3, any path other than `/` on an IAM, STS, Secrets Manager, SSM, EC2 or
   Service Quotas host, an `x-amz-*`, `x-amzn-*` or `smithy-protocol*` header
   outside the declared/replaced/dropped headers or with a name that is not an
   HTTP token, a repeated declared header, a path or query with no single
   canonical form, any query string on an IAM, STS, Secrets Manager, SSM, EC2
   or Service Quotas host, and `range` or a conditional header on an IAM, STS
   or SSM host.
4. **The authorize call gains `signing`**, from the table:
   `{"service", "region", "service_model"}`. The body travels as it does
   today. The AWS gate's declared headers, 84 names and one prefix at the
   gate's botocore pin, come from the service models by a fixed rule.
5. **Every AWS deny is checked against a byte template** per protocol:
   status 400 to 499 but 429, one content type, one of two codes, at most
   64 KiB. Anything else is a `503`, as for any invalid answer. Every deny
   also says whether a pending approval names its call (`pending_approval`).
6. **The credential is one ciphertext**, `{access key id}:{secret access
   key}`, long-term `AKIA` keys only (C31), from the preset
   `aws`, which carries the gate `aws`. `scro setup aws` writes path-style S3
   addressing, so one host per region serves every bucket.
7. **The mint guard** withholds any IAM, STS or SSM response that carries a
   new credential, as an XML element or a JSON key, and any partial one.
   This keeps a floor in the proxy now that IAM and STS sit behind a gate
   instead of outside the table. On S3 the proxy relays the bytes S3 sends,
   and an object read's encoded answer goes unscrubbed (section 8).
8. **AWS read-through fetches** are signed, are named by operation or
   service, spend the fetch budget and leave a vault audit record, `POST`s
   included.
9. **The request record** keeps `signing` and the declared headers. Allowed
   calls leave the table, and the records that pending approvals name are
   evicted last. An AWS approval keeps C21: its request id moves to the
   latest call that joins it, so a lost record heals on the agent's next
   retry.

## 1. Scope

In scope, as `aws-gate.md` §1: IAM, STS, the Bedrock control plane and
runtime, Secrets Manager, SSM, EC2, Service Quotas and S3 general-purpose buckets, in the `aws`
partition.

Out of scope. These hosts stay out of the table, so a request to one goes
through a blind tunnel with the placeholder signature and fails at AWS
(`scro.md` §5):

- `bedrock-agent`, `bedrock-agent-runtime`, S3 Control, S3 Express directory
  buckets, access points, Multi-Region Access Points and Object Lambda, and
  every partition but `aws`. `aws-gate.md` §1 already lists most of these.
- FIPS (`*-fips.*`) and dual-stack (`*.api.aws`, `s3.dualstack.*`) hosts.
  botocore builds them only when asked (verified: `use_fips_endpoint` and
  `use_dualstack_endpoint` in `Config` gave those hosts, the defaults did
  not). `sigv4.md` §2 listed them. They are left out to match
  `aws-gate.md` §1, and each can join later as one more table row.

What changes from `sigv4.md`:

- IAM and STS are table hosts now, behind the AWS gate (`scro.md` §5,
  "Default deny for unknown hosts"). `sigv4.md` §3's "STS and IAM need no
  deny rule" is replaced by the gate's locked actions plus the mint guard
  (section 8).
- The Bedrock runtime is behind the AWS gate (spar-11 §3, G2/P5). Converse,
  ConverseStream and CountTokens take an `s3Location` in their media blocks,
  so the model can read and repeat back an S3 object the key reaches
  (spar-11 §1 item 1). A round trip before each model call now gates a data
  read, so proxy D144's reason no longer holds for Bedrock (section 15).
- The `X-Amzn-Bedrock-*` headers are declared headers, not provider headers.
  With a gate the provider headers are dropped (proxy D143).
- The control-plane host is in the table (section 11, #1).

## 2. Terms

The glossary's phase 5 rows (`23718cb`) are used as written: declared
headers, sigv4 host table, AWS gate, service model, service reference, data
read, passed role, idempotency token, secret member, ask refusal, retry
digest. "The reviewed list" is the gate's list of secret members,
`gate/packages/core/src/aws/secret-members.ts` (`aws-gate.md` §3). Two
concepts here had no term; both are glossary rows now:

| Term | Meaning |
|---|---|
| mint guard | The proxy process withholding an IAM, STS or SSM response whose body carries a new credential, such as an access key secret or a session token, whatever the gate decided. A backstop in the proxy behind the AWS gate's locked actions (section 8). |
| operation fetch | A read-through fetch for the AWS gate that names its AWS operation: `Action=` in a Query-protocol form body, or `x-amz-target` for a JSON-protocol service. It is checked against the gate's operation list, and it spends the fetch budget like a fetch `GET` (section 9). |

## 3. The sigv4 host table

A pure package, `internal/sigv4`, maps a canonical host (no `:443`) to one
row. The client's own `Credential=` scope is never read.

| Host | Service model | Signing name | Region | Protocol |
|---|---|---|---|---|
| `bedrock-runtime.{r}.amazonaws.com` | `bedrock-runtime` | `bedrock` | `{r}` | rest-json |
| `bedrock.{r}.amazonaws.com` | `bedrock` | `bedrock` | `{r}` | rest-json |
| `iam.amazonaws.com` | `iam` | `iam` | `us-east-1` | query, `2010-05-08` |
| `sts.amazonaws.com` | `sts` | `sts` | `us-east-1` | query, `2011-06-15` |
| `sts.{r}.amazonaws.com` | `sts` | `sts` | `{r}` | query, `2011-06-15` |
| `secretsmanager.{r}.amazonaws.com` | `secretsmanager` | `secretsmanager` | `{r}` | json 1.1, target prefix `secretsmanager` |
| `ssm.{r}.amazonaws.com` | `ssm` | `ssm` | `{r}` | json 1.1, target prefix `AmazonSSM` |
| `ec2.{r}.amazonaws.com` | `ec2` | `ec2` | `{r}` | ec2, `2016-11-15` |
| `servicequotas.{r}.amazonaws.com` | `servicequotas` | `servicequotas` | `{r}` | json 1.1, target prefix `ServiceQuotasV20190624` |
| `s3.amazonaws.com`, `{b}.s3.amazonaws.com` | `s3` | `s3` | `us-east-1` | rest-xml |
| `s3.{r}.amazonaws.com`, `{b}.s3.{r}.amazonaws.com` | `s3` | `s3` | `{r}` | rest-xml |

- **Service model** is botocore's service name: the directory under
  `botocore/data/` and the name `boto3.client()` takes. The gate classifies
  by it, since the signing name `bedrock` serves two service models
  (verified: `metadata.signingName` of both, and the scopes below).
- **Signing name and region are verified.** boto3 1.42.63, with placeholder
  keys and the region `us-east-1` or `eu-west-1`, signed each default host
  with these scopes. IAM signed `us-east-1` from either region, at
  `iam.amazonaws.com`. STS went to the regional host. S3 in `us-east-1` went
  to `my-bucket.s3.amazonaws.com`, a bucket name too short for a host went to
  `s3.amazonaws.com/b`, and in `eu-west-1` it went to
  `my-bucket.s3.eu-west-1.amazonaws.com`. The global hosts' signing regions
  are also in `botocore/data/{iam,sts}/*/endpoint-rule-set-1.json.gz`
  (verified).
- **Protocol, API version, target prefix and JSON version** are each
  service's `metadata` in `service-2.json.gz`, the same in 1.42.63 and
  1.43.123 (verified). The query and `ec2` rows also carry `api_version` and `xml_namespace`
  (`https://iam.amazonaws.com/doc/2010-05-08/`,
  `https://sts.amazonaws.com/doc/2011-06-15/`,
  `http://ec2.amazonaws.com/doc/2016-11-15/`, verified), which the deny
  template uses (section 10).
- **`{r}`** is `^(us|eu|ap|sa|ca|me|af|il|mx)-[a-z]+-[0-9]+$`: the `aws`
  partition's `regionRegex` in `botocore/data/partitions.json`
  (`^(us|eu|ap|sa|ca|me|af|il|mx)\-\w+\-\d+$`, verified), narrowed to ASCII.
  Every region listed for the partition there matches it but the
  pseudo-region `aws-global` (verified). GovCloud (`us-gov-…`) does not.
- **`{b}`** is one DNS label, `[a-z0-9][a-z0-9-]{1,61}[a-z0-9]`, with no
  dot. botocore sends a dotted bucket name path-style over HTTPS (verified:
  `GetBucketPolicy` on `my.dotted.bucket` went to
  `s3.amazonaws.com/my.dotted.bucket?policy`), and S3's wildcard
  certificate does not match a dotted bucket host
  ([virtual hosting](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html),
  read). The bucket-host rows serve a client that still addresses
  virtual-hosted (section 6).
- **A table host carries the AWS gate.** `presets.GatedHosts` cannot list
  hosts that hold a region or a bucket. The gate rules of `credential.put`
  and `credential.put_many` (`internal/admin/actions.go` `gateRules`) also ask
  the table: any table host maps to the gate `aws`. So C11's rules hold:
  every credential on a table host carries `aws`, and no credential mixes a
  table host with a host of another gate.
- **A `sigv4` injection only on a table host.** `credential.put` refuses one
  elsewhere. The signer checks again at sign time, and it signs only for a
  credential whose gate is `aws`, after an `allow`.
- **Shared vectors.** `proxy/docs/testdata/sigv4_hosts.json` lists accepted
  hosts with their row, and refused ones: FIPS and dual-stack, `iam.cn-…`,
  `us-gov-…`, a dotted bucket, an `s3-accesspoint` and an `s3express` host, a
  bad region, a trailing dot. The gate copies it into its testdata, as
  `request_hash.json` is copied (`aws-gate.md` §9 item 17).

## 4. The signer

What `sigv4.md` §2 designed, re-derived for the table's services. The proxy
signs the request it is about to send, after the gate's `allow` and the
request hash check.

```
CanonicalRequest = METHOD \n CanonicalURI \n CanonicalQuery \n CanonicalHeaders \n SignedHeaders \n hex(SHA-256(body))
StringToSign     = "AWS4-HMAC-SHA256" \n {x-amz-date} \n {YYYYMMDD}/{region}/{signing name}/aws4_request \n hex(SHA-256(CanonicalRequest))
Authorization    = AWS4-HMAC-SHA256 Credential={key id}/{scope}, SignedHeaders={…}, Signature={hex}
```

Per [Create a signed AWS API request](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html)
(read): `UriEncode` leaves only `A-Z a-z 0-9 - . _ ~` unencoded, uses
uppercase hex, and encodes space as `%20`. The canonical headers must include
`host`, `content-type` when present, and every `x-amz-*` header sent. The
names are sorted and the values trimmed, with runs of spaces collapsed.

- **Canonical URI, every service but S3:** the path exactly as sent, then
  `UriEncode` with `/` kept. A path already percent-encoded is encoded once
  more, as botocore does (`botocore/auth.py` `SigV4Auth._normalize_url_path`:
  `quote(normalize_url_path(path), safe='/~')`). botocore also removes dot
  segments and empty segments first (`botocore/utils.py`
  `remove_dot_segments`, whose comment says AWS services require it). The
  proxy refuses a path with an empty or a dot segment instead, so it never
  has to guess how a server normalizes. The allowlist already refuses dot
  segments (proxy D16, D31).
- **An encoded `/` on rest-json hosts.** botocore sends a Bedrock model id
  given as an ARN with its `/` encoded inside one label (verified on
  1.42.63, and in spar-11 §1 item 12 on 1.43.123):
  `/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aapplication-inference-profile%2Fabc123/converse`,
  signed as `/model/arn%253Aaws…%252Fabc123/converse`. Proxy D16 refuses an
  encoded `/` in every path, which refuses every Bedrock call by ARN. On the
  two rest-json rows only, the allowlist accepts `%2F` inside a segment and
  matches that segment as one, so `* /model/*/invoke-with-bidirectional-stream`
  still denies. This holds only if Bedrock's router splits on a raw `/`
  before it decodes a label (inference: the rest-json label encoding implies
  it, but it was not checked). S3, the other table rows and every host
  outside the table keep D16's refusal. `internal/allowlist` stays pure:
  the caller passes the row's permission in the request it matches.
- **Canonical query:** split on `&`, then each pair at its first `=`;
  percent-decode name and value, `UriEncode` each, and sort by name, then
  value. A bare key becomes `key=`, as the page above shows for `?acl`. A
  raw `+` and a `%` that is not followed by two hex digits are refused: the
  proxy cannot tell how the server decodes them. botocore never sends either
  in a URL: it encodes with `quote(…, safe='-_.~')`, verified in its
  captures. (Form bodies are another matter: botocore sends `+` there, and
  the gate decodes it as a space, spar-11 §1 item 2.)
- **No query string at all** on a query, ec2 or json protocol host, not even a
  bare `?`. Those protocols put every parameter in the body (smithy
  [awsQuery](https://smithy.io/2.0/aws/protocols/aws-query-protocol.html):
  `POST` to the root URL, form body; [awsJson1_1](https://smithy.io/2.0/aws/protocols/aws-json-1_1-protocol.html):
  `POST` to `/`; both read). So the gate never has to decide between a
  parameter in the URL and one in the body (inference: a Query server reads
  URL parameters too). The preset also allows only `POST /` on these hosts
  (section 6).
- **Signed headers:** `host`, `x-amz-date`, and every forwarded and declared
  header the proxy sends except `user-agent`, which the page above and
  botocore (`SIGNED_HEADERS_BLACKLIST` in `botocore/auth.py`) both leave out.
  S3 adds `x-amz-content-sha256` (section 5). Go's transport adds
  `Content-Length` and, on every row but S3's, `Accept-Encoding` after
  signing, unsigned, as `sigv4.md` §2 has it. The S3 rows' transport asks
  for no encoding (section 8, C63).
- **Payload:** `hex(SHA-256(body))` of the buffered body (proxy D55); the
  empty-string hash for no body. No `x-amz-content-sha256` header except on
  S3 (botocore sends it for other services only when payload signing is off,
  `botocore/auth.py` `_modify_request_before_signing`).
- **Clock:** one reading of `proxy.Config.Now` for `x-amz-date` and the
  scope date, as `sigv4.md` §2.
- **Never sent:** the client's `Authorization`, `X-Amz-Date`,
  `X-Amz-Security-Token` and `X-Amz-Content-Sha256`. The proxy replaces them
  or drops them.
- **The signer is pure.** `internal/sigv4` takes the method, the URL, the
  headers it will send, the body hash, the time, the row and the key pair,
  and returns the `Authorization` value and the signature. `Inject` calls it
  for the scheme `sigv4`, and `WireForms` gets the signature for the scrub
  (section 8).

### Declared headers and repeats

`forwarded` (`internal/proxy/inject.go`) reads a fixed list of names with
`h.Values(name)` and refuses a name that appears twice (`errDuplicateHeader`),
but joins User-Agent's lines with a space (C89).
The `x-amz-meta-` prefix has no fixed name, so `forwarded` also walks every
key of the request's header map and takes each key whose lower-case form
starts with a declared prefix, under the same rule: more than one value is
`400`.

That is enough because Go's `http.ReadRequest` puts every case variant of a
name into one canonical key. Verified with a request carrying
`X-Amz-Meta-A: 1` and `x-amz-meta-a: 2`, which read as one key
`X-Amz-Meta-A` with two values.

It holds for names that are HTTP tokens. `http.ReadRequest` also accepts a
space before the colon and keeps that name uncanonicalized (verified with Go
1.27.3: `X-Amz-Meta-A : v` reads as the key `X-Amz-Meta-A `), and a prefix
match would take it. So `forwarded` refuses a name under a declared prefix
that is not a token (`errHeaderName`), and the header name refusal below
catches it first (C65). A fixed name never matches such a key, so any other
one is dropped.

### Refused before the authorize call

Each is a new refusal kind in `internal/proxy/refusal.go` (D115). The proxy
checks them after the allowlist, on the exact URL it would send, and before
it buffers the body or calls the gate, so the gate never classifies a
request the proxy would not sign as given:

| Refusal | When | Status |
|---|---|---|
| query authentication | the URL query has `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Signature`, `X-Amz-Date`, `X-Amz-SignedHeaders`, `X-Amz-Expires` or `X-Amz-Security-Token`, or SigV2's and S3's HMAC-SHA1 presigned URLs' `AWSAccessKeyId`, `Signature`, `SignatureMethod`, `SignatureVersion`, `SecurityToken` or `Expires`, in any case (`scro.md` §5, "Presigned URLs"). SigV2's `Timestamp` is not on the list: DataZone's `GetLineageNode` takes a `timestamp` query parameter, and a SigV2 query always carries `Signature`. The proxy would otherwise send two authentications. | 403 |
| `aws-chunked` body | `content-encoding` names `aws-chunked`, or the request carries `x-amz-trailer` or `x-amz-decoded-content-length`, or the client's `x-amz-content-sha256` starts with `STREAMING-` (section 5) | 400 |
| request content encoding | any `content-encoding` on a table host but S3. On S3 it is object metadata. Elsewhere the gate would classify bytes that AWS may read another way. No operation in scope has a `requestcompression` trait (verified on 1.42.63, and in spar-11 §1 item 3 on 1.43.123), and whether these services decode a gzip request body is unchecked. The AWS module never gunzips | 400 |
| header name | a header the proxy would forward or judge as a declared header, any `x-amz-*`, `x-amzn-*` or `smithy-protocol*` name, whose lowercased name is not an RFC 9110 token, such as `X-Amz-Meta-A : v` or `Smithy-Protocol : rpc-v2-cbor` with a space before the colon (C65). The signer refuses such a name, so after the gate it could only fail | 400 |
| range or conditional | `range`, `if-range`, `if-match`, `if-none-match`, `if-modified-since` or `if-unmodified-since` on an IAM, STS or SSM host, since the mint guard reads only whole answers (section 8, C64) | 400 |
| unsupported AWS protocol | `smithy-protocol` on any table host, `x-amz-target` off a `json` row, an `Accept` media range naming `application/cbor` or `+cbor` on any table host, a `Content-Type` naming `application/cbor` or `+cbor` off S3, malformed RFC 9110 media-type syntax (`Accept` on any table host and `Content-Type` off S3: every range must match strict `1*tchar "/" 1*tchar` with valid optional parameters, `Accept` allows comma-separated lists and empty list elements, and `Content-Type` off S3 requires a single non-empty value; both return syntax-specific guidance rather than CBOR removal advice), or a path other than `/` on a `query`, `ec2` or `json` host (such as `/service/<svc>/operation/<op>`) | 400 |
| undeclared AWS header | a header named `x-amz-*`, `x-amzn-*` or `smithy-protocol*` that is not a declared header of the AWS gate and not one the proxy replaces (`x-amz-date`, `x-amz-content-sha256`, `x-amz-security-token`) or drops (`x-amz-user-agent`, `x-amzn-trace-id`) (section 10, item 5) | 400 |
| repeated header | a forwarded or declared header, `x-amz-meta-*` included, that appears more than once, User-Agent aside (`errDuplicateHeader` in `internal/proxy/inject.go`, now reaching the prefix) | 400 |
| reserved bucket | an S3 bucket name, the `{b}` label or a path-style first segment, raw or percent-decoded, in any case, that ends with a suffix S3 reserves for access point aliases, Object Lambda aliases, Multi-Region Access Points, directory buckets or table buckets (section 5, `sigv4.ReservedBucket`). These reach resources outside the table | 400 |
| query on an RPC host | any query string on a query, ec2 or json protocol host. Checked before the canonical form, so it keeps its own reason | 400 |
| no canonical form | a path or query the rules above refuse, or an S3 path that is not already canonical (section 5; `sigv4.CheckTarget`), or a forwarded or declared header value but `user-agent`'s outside printable ASCII, which the signer refuses (C33) | 400 |

On a table host every refusal, the existing ones included, uses the
protocol's error template (section 10), so the SDK prints the reason. The
code is `AccessDenied` (query, rest-xml) or `AccessDeniedException` (json,
rest-json) for a 4xx, and `ServiceUnavailable` or
`ServiceUnavailableException` for a 5xx, whose status the SDK retries anyway.
A refusal made before any authorize call has no request id, so the XML
templates leave out `RequestId`, which botocore reads only when present
(`botocore/parsers.py` `QueryParser._do_error_parse`; verified). The
refusals after the call leave it out too, so no refusal of the proxy process
carries one. A 5xx in the query template says `<Type>Receiver</Type>`.

Before these, a credential that does not fit its host is refused with `403`:
on a table host, one without the gate `aws` or with an injection that is not
`sigv4`; off the table, one with the gate `aws`. The put checks (C33) refuse
both, so this catches a credential stored before them.

## 5. The S3 signer

Built later in the phase (section 14, step 7). It differs from section 4 in
four places.

- **Canonical URI: the path as sent, encoded once.** S3's signer does not
  normalize or re-encode (`botocore/auth.py` `S3SigV4Auth._normalize_url_path`
  returns the path; verified). The server canonicalizes the path it receives
  (inference). So the proxy requires the path to be in `UriEncode` form
  already, with `/` kept: decoding it and encoding it again must give the
  same bytes. Otherwise it refuses. botocore sends keys in that form
  (verified: key `a/b c.txt` went out as `/b/a/b%20c.txt`). Dot segments,
  an encoded `/` and an encoded `%` are refused by the allowlist (proxy D16,
  D31), which section 4's `%2F` exception does not touch. The allowlist
  collapses `//` and ignores a trailing `/`, so it passes empty segments;
  the signer refuses them instead (C33, C35), as does the canonical form
  refusal before the gate. So an S3 key with a `.` or `..` segment, `//`, a
  trailing `/`, `%` or `\` cannot pass, which fails closed.
- **Reserved bucket suffixes are refused.** A bucket name never ends with
  `-s3alias`, `--ol-s3`, `.mrap`, `--x-s3` or `--table-s3`: S3 reserves them
  for access point aliases, Object Lambda aliases, Multi-Region Access
  Points, directory buckets and table buckets
  ([bucket naming rules](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html),
  read). An alias matches `{b}` and works path-style on `s3.{r}`, so it
  would reach an access point, which section 1 leaves out of the table. The
  proxy refuses a first path segment or a `{b}` label with one of these
  suffixes before the gate, and the gate's S3 matcher refuses them too.
- **`x-amz-content-sha256: hex(SHA-256(body))`, always.** S3 requires the
  header ([signed request](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html),
  read: "The `x-amz-content-sha256` header is required for Amazon S3 AWS
  requests"). The proxy holds the whole body, so it always signs the real
  hash. That is also what botocore sends for a body it can hash (verified on
  `PutBucketPolicy` and on `PutObject` under `when_required`).
- **No `aws-chunked`** (spar-11 §3, P8; its row 2 confirms the captures). By
  default botocore sends a `PutObject` body over HTTPS framed as
  `aws-chunked`, with a CRC32 in a trailer and the payload unsigned
  (verified: `Content-Encoding: aws-chunked`,
  `X-Amz-Trailer: x-amz-checksum-crc32`, `X-Amz-Decoded-Content-Length`,
  `X-Amz-Content-SHA256: STREAMING-UNSIGNED-PAYLOAD-TRAILER`, and a body of
  `5\r\nhello\r\n0\r\nx-amz-checksum-crc32:…\r\n\r\n`; `botocore/httpchecksum.py`
  `_apply_request_trailer_checksum`). The proxy refuses it:
  - The trailer is a header that rides at the end of the body. The proxy
    parses no AWS request body (C7), and the gate sees only the first 64 KiB, so
    nobody would check what the trailer names. Whether S3 honors a trailer
    other than a checksum is unchecked.
  - Signing `STREAMING-UNSIGNED-PAYLOAD-TRAILER` leaves the payload out of
    the signature. A signature that leaked past the scrub would then serve
    any body of the same length within S3's clock window.
  - Re-framing with signed chunks would change the bytes the gate saw, and
    the proxy forwards exactly the bytes it buffered (`seam.md` §1).
  - The setup line `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` turns
    the framing off. It is a shared setting of every current AWS SDK and the
    CLI, default `WHEN_SUPPORTED`
    ([data integrity](https://docs.aws.amazon.com/sdkref/latest/guide/feature-dataintegrity.html),
    read). With it, boto3 sent `PutObject` as a plain body with its SHA-256
    (verified). s3transfer, behind `upload_file` and `aws s3 cp`, then adds
    no default `ChecksumAlgorithm` either (`s3transfer/manager.py`
    `_add_operation_defaults` acts only on `when_supported`; verified). A
    caller who passes `ChecksumAlgorithm` itself gets the trailer again, and
    the refusal says to drop it.
  - Operations that require a checksum still send it in a header, not a
    trailer. `PutBucketPolicy` sent `x-amz-checksum-crc32` and
    `x-amz-sdk-checksum-algorithm` under `when_required` (verified). Both are
    declared headers.
- **Region and host:** from the table. A bucket named in the host is still
  part of the signed `host`. S3 answers a request at the wrong region's
  endpoint with a `301`, a `307` or a `400`
  ([virtual hosting](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html),
  read), and the proxy relays it. The proxy follows no redirect
  (`PRODUCT.md` "Allowlist"). botocore retries at the bucket's region
  (`aws-gate.md` §5 cites `S3RegionRedirectorv2`), which works only when the
  credential names that region's host.

Sizes: the 64 MiB body limit (proxy D55) holds for uploads through
s3transfer, which switches to multipart at 8 MiB with 8 MiB parts
(`s3transfer/manager.py` `TransferConfig` defaults; verified). A single
`PutObject` over 64 MiB gets `413`.

## 6. The credential and the preset `aws`

### The record

- **Secret:** the bytes `{access key id}:{secret access key}`, the one
  ciphertext that a joined key pair holds (`intake.md` §2 left this to the
  preset). The proxy splits at the first `:`. The key id is `[\w]+`, 16 to
  128 characters (IAM `accessKeyIdType` in `botocore/data/iam/…/service-2.json.gz`,
  verified), so it holds no `:`. The split needs no assumption about the
  secret's alphabet.
- **Checks at `credential.put` and each `credential.put_many` item**, after
  the proxy opens the ciphertext (`CheckCiphertext`):
  - the key id matches `AKIA[A-Za-z0-9_]{12,124}` (C31);
  - the secret is 1 to 128 printable ASCII bytes (inference: real secrets
    are 40 base64 characters, but nothing checked here depends on that);
  - every injection on a table host is `{host, scheme: "sigv4"}` with no
    `name`; every injection of the credential is `sigv4` or none is; and
    `gate` is `aws`.
- **Record MAC: no change.** `sigv4` is a new value of the existing `scheme`
  member, and no member is added, so `docs/formats.md`'s canonical record and
  the vectors stay.
- **Key id inside the ciphertext** (section 11, #5).
- **Temporary keys:** `ASIA` keys are refused at put
  ([IAM identifiers](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html),
  read: `AKIA` is an access key; `ASIA` is a temporary STS key id, "unique
  only in combination with the secret access key and the session token").
  `scro import` already skips a profile with `aws_session_token`
  (`intake.md` §2). `x-amz-security-token` is never sent.

### The preset

| Member | Value |
|---|---|
| `Name`, `Gate` | `aws`, `aws` |
| hosts, per region `{r}` the person picks | `bedrock-runtime.{r}`, `bedrock.{r}`, `sts.{r}`, `secretsmanager.{r}`, `ssm.{r}`, `ec2.{r}`, `servicequotas.{r}`, `s3.{r}`, each `.amazonaws.com`; once, `iam.amazonaws.com`; with `us-east-1`, also `s3.amazonaws.com`. Optionally, per bucket `{b}` the person names, `{b}.s3.{r}.amazonaws.com`, plus `{b}.s3.amazonaws.com` in `us-east-1` |
| allow | `* /**` on the Bedrock and S3 hosts; `POST /` on the IAM, STS, Secrets Manager, SSM, EC2 and Service Quotas hosts |
| deny | `* /model/*/invoke-with-bidirectional-stream` on the runtime host: its input is an event stream whose events are signed one by one (`sigv4.md` §2), so the proxy cannot sign it. Its deny note names `converse-stream` for text |
| inject | `sigv4` on every host |
| `Env`, `Placeholder` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`; `scro` (section 11, #2) |
| `Setup` | section 7 |
| `HostEnv` | none: a custom endpoint is outside the table |

- **Hosts hold a region and, optionally, a bucket**, so the preset carries
  host templates. `GET /v1/presets` gains `host_params`, the pattern of
  `{r}` and `{b}` from section 3, so the vault page fills them in.
  `credential.put` checks only real hosts. `presets.Naming`, which picks a
  credential's setup lines (proxy D163), matches a table host to `aws`.
- **The vault page form:** one or more regions, each checked against `{r}`;
  the services, all on by default; and two secret fields, "Access key ID"
  and "Secret access key", joined with `:` before sealing. Bucket names are
  an optional field under "Clients that address buckets by host", each
  checked against `{b}`. A key id that starts `ASIA` is refused next to its
  field before any tap.
- **Path style serves every bucket** (spar-11 §3, P9). botocore addresses a
  bucket virtual-hosted by default (verified, section 3), and the allowlist
  has no wildcard hosts (proxy D166). `scro setup aws` therefore writes
  `addressing_style = path` under `s3` in `~/.aws/config` (section 7). Then
  `s3.{r}`, which every credential from this preset names, reaches every
  bucket in that region. Per-bucket hosts add setup and no security, so they
  stay optional, for a client that ignores the config file, as Pinecone's
  index hosts are added (D166). botocore takes `addressing_style` only from
  the config file or code, not from the environment
  (`botocore/configprovider.py` maps it to no variable; verified), so setup
  lines alone cannot switch it.
- **The `.env` import** (`dotenv.js`) maps `AWS_ACCESS_KEY_ID` and
  `AWS_SECRET_ACCESS_KEY` to the preset and joins the two from one source.
  It does the same for an intake's `[name] aws_access_key_id` and
  `[name] aws_secret_access_key` (`intake.md` §2). A source that also sets
  `AWS_SESSION_TOKEN` is listed, not imported. `AWS_REGION` and
  `AWS_DEFAULT_REGION` stay local settings (proxy D164); the page may prefill
  the region from them.
- **The intake meets C11.** `credential.put_many` refuses a host of a preset
  with a gate (proxy D134, C11), and the intake seals only through
  `put_many` (`intake.md` §4). C31 amends C11: `put_many` takes a new `aws`
  credential, and still never replaces a credential that carries a gate
  (D149's part stays). So `scro import` seals a pair from
  `~/.aws/credentials` through the intake, and the batch dialog shows the
  AWS item's hosts.

### The IAM policy backstop

The IAM policy on the stored key bounds what a signed request can do
(`sigv4.md` §2), whatever the gate decides. `proxy/docs/deploy.md`
"IAM policy backstop" holds the policy for the stored key's user, with its
action names checked against the service reference and its condition keys
against AWS's pages. This section keeps the reasoning:

- An explicit `Deny` on the credential-minting actions of `aws-gate.md` §2
  (`iam.credential_write`, `sts.credential_mint`, `ssm.credential_mint`).
- A `Deny` on every direct call whose `aws:SourceIp` is not the VM's egress
  address.
- An explicit `Deny` on `s3:GetObject` when the request came through
  Bedrock (spar-11 §1 item 1), so a Converse `s3Location` the gate missed
  still reads nothing:

  ```json
  {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*",
   "Condition": {"ForAnyValue:StringEquals": {"aws:CalledVia": ["bedrock.amazonaws.com"]}}}
  ```

  `aws:CalledVia` is a global, multivalued string key. It is present only
  when a service that supports it uses the principal's own credentials to
  call another service. It is absent on a direct call and when the service
  uses a service role
  ([global condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html),
  read). The service reference does not settle it: `s3:GetObject` lists only
  service keys (`s3:ResourceAccount`, `s3:x-amz-content-sha256` and others),
  and `bedrock.json` never mentions `CalledVia` (service reference v1,
  fetched this session). **Inference:** that Bedrock reads an `s3Location`
  with the caller's credentials through a forward access session, and so sets
  the key. If it does not, the statement denies nothing, and the gate's
  `object.read` on an `s3Location` is the only control. The 5c e2e cannot
  test this, since it needs real AWS. The live smoke can (section 14, step
  9).

## 7. Setup lines

The preset's `setup` (proxy D163):

```
export AWS_CA_BUNDLE="$SSL_CERT_FILE"
export AWS_DEFAULT_REGION={region}
export AWS_REGION={region}
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
export AWS_STS_REGIONAL_ENDPOINTS=regional
```

plus `export AWS_ACCESS_KEY_ID=scro` and `export AWS_SECRET_ACCESS_KEY=scro`
from `Env` (proxy D161).

A machine token with several AWS credentials can export each under distinct
placeholder names. Set the SDK's `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` from the chosen credential's exported variables.
See `gate/skills/scro/references/aws.md` for the command and
`proxy/docs/ARCHITECTURE.md` step 5 for when the access key ID selects a
credential.

- `AWS_CA_BUNDLE`, `AWS_DEFAULT_REGION` and `AWS_REGION`: as `sigv4.md` §6.
  `{region}` is filled from the credential's hosts; when they name several
  regions, the page prints neither region line and adds a comment saying to
  pass the region in code.
- `AWS_REQUEST_CHECKSUM_CALCULATION=when_required`: section 5. botocore
  reads it (`botocore/configprovider.py`; verified).
- `AWS_STS_REGIONAL_ENDPOINTS=regional`: botocore 1.42.63 already goes to the
  regional STS host (section 3). The line keeps an SDK whose default is the
  global host (inference) on a host the credential names. botocore reads the
  variable (`botocore/configprovider.py`; verified).
- Every line fits proxy D163's shapes (`export NAME=word`, or
  `export NAME="$NAME"`) once `{region}` is filled.
- The intake's result prints the same lines (`intake.md` §3).
- **`scro setup aws` also writes `~/.aws/config`** (the CLI is the gate PM's):
  under `[default]`, the nested setting `s3 =` with `addressing_style =
  path`, keeping every other line of the file. A profile picked with
  `AWS_PROFILE` reads its own section only (verified, botocore 1.43.123,
  C61), so `scro setup aws` writes the setting to that profile's section too
  when the environment names one. The
  manual path, with setup lines only, either adds that setting by hand or
  names each bucket's host on the credential (section 6). The page's "Show
  setup lines" says so in a comment.

## 8. Scrub and the mint guard

### Scrub

`WireForms` for `sigv4` returns, longest first: the request's signature (64
hex), the secret access key and the access key id, as `sigv4.md` §5. S3's
`SignatureDoesNotMatch` errors echo the key id and the signature provided
(inference), and IAM's `ListAccessKeys` returns key ids. Both come back
redacted. The longest form is 64 bytes, so the scrub holds back 63 (D141).
The event-stream effects of `sigv4.md` §2 stand: a redaction inside an event
breaks its CRC, and the SDK fails closed.

**S3 object reads** (C63). On the S3 rows the proxy relays the bytes S3
sends. Their transport has Go's transparent decompression off, so it sends
no `Accept-Encoding` and decodes nothing. S3 sends an object's stored
`Content-Encoding` whatever the request asks, and `?response-content-encoding=`
sets one on any object. A decoded answer would drop `Content-Encoding` and
`Content-Length` and keep the `x-amz-checksum-*` header of the stored bytes,
so botocore's checksum check would fail or the client would get other bytes
than the object. With `Range` the default transport asks for no gzip, and
D84's `502`, which botocore retries, met every encoded object.

- **Relayed as sent:** a `2xx` answer to an object read that carries a
  `Content-Encoding`. Its body is not scrubbed and keeps its
  `Content-Length`; its header is scrubbed as any. The body is an object
  someone stored: AWS never writes the credential into it, and a redaction
  would corrupt the object and its checksum.
- **An object read** (`sigv4.ObjectRead`) is a `GET` on an S3 row that names
  a bucket and a non-empty key, whose query names only `GetObject`'s
  querystring members at botocore 1.44.15: `versionId`, `partNumber` and
  the six `response-*` (read in the gate's `models.gen.ts`). The proxy tells
  it from the URL it sends, never from the answer, so it fails closed: a
  subresource such as `?acl` or `?attributes`, `ListParts`' `uploadId`,
  `x-id`, any other or undecodable name, or a path with no key is no object
  read. A request it misplaces keeps the scrub and at worst gets the `502`.
- **Everything else keeps D84:** every other S3 answer with a
  `Content-Encoding` and a body is a `502`, and the other table hosts keep
  the default transport, which asks for gzip and decodes it for the scrub.

### Mint guard

`PRODUCT.md` "Allowlist": "The allowlist denies any route whose response
contains a new credential", naming `sts:GetSessionToken` and
`iam:CreateAccessKey`. Both are `POST /` on hosts whose other operations the
gate allows, so no path rule can deny them. The control moves to the gate's
locked actions (`aws-gate.md` §2: `iam.credential_write`,
`sts.credential_mint`, `ssm.credential_mint`). A compromised gate could still allow
one (`scro.md` §8, residual risk), so the proxy keeps its own floor:

- **Hosts:** the IAM, STS and SSM rows. These are the table's services whose
  operations return a minted credential. That is S3 `CreateSession` aside,
  which serves directory buckets, whose hosts are outside the table
  (inference).
- **Markers: the output secret members of IAM, STS and SSM on the reviewed
  list** (spar-11 §1 item 11), not the `sensitive` flag:
  - `SecretAccessKey`, `SessionToken` (STS credentials; SSM `GetAccessToken`);
  - `ServicePassword`, `ServiceCredentialSecret` (IAM service-specific
    credentials);
  - `Base32StringSeed`, `QRCodePNG` (IAM virtual MFA devices);
  - `WebIdentityToken` (STS `GetWebIdentityToken`);
  - `ActivationCode` (SSM `CreateActivation`).

  These are the outputs of the locked rows that return a credential
  (`aws-gate.md` §2: `iam.credential_write`, `sts.credential_mint`,
  `ssm.credential_mint`). The flag would miss two of them: STS's
  `SessionToken` is not marked `sensitive` (spar-11 §1 item 5; verified at
  1.43.123), and neither is `ActivationCode` (`aws-gate.md` §2).
  `TokenValue` (SSM `StartSession`, `ResumeSession`) is not a marker. C31
  makes `ssm.session` `deny`, not locked, so a signed rule may allow a
  session, and withholding its token would break the allowed call. A
  compromised gate that allows a session is the loophole C31 accepts for
  `ssm.run` too. The
  gate's model script writes these names from the reviewed list to
  `proxy/docs/testdata/aws_floor.json`, beside `aws_headers.json`, and a Go
  test pins the marker list to that file (section 13).
- **Both forms, on every guarded host, whatever the content type**
  (spar-11 §1 item 5). Each marker matches as the XML element `<Name>` and
  as the JSON key `"Name"`. A Query service may answer in JSON when the
  client sends `Accept: application/json` (inference, spar-11 item 5), and
  `accept` stays a forwarded header. The JSON form is the quoted name: the
  same name inside a JSON string is escaped (`\"Name\"`) and does not match.
  XML text carries quotes raw, so an XML answer whose text holds the quoted
  name is withheld too. That fails closed.
- **How:** the proxy buffers these hosts' responses, up to 8 MiB, the fetch
  listener's bound (`internal/fetch` `DefaultMaxResponseBytes`). On a
  marker it sends no byte of the response. Instead it answers `403`
  `AccessDenied` in the protocol's shape: "scro: the response carried a new
  credential; the proxy process withheld it". It logs one line with the
  credential, the host and the marker, never a value. A larger response gets
  `502`. These are small XML and JSON answers (inference), and no streaming
  response comes from them, so buffering costs only latency (D141 is about
  streamed answers).
- **Whole answers only** (C64). A marker matches a start tag or a quoted
  JSON key, so a slice that holds a value and only its closing tag would
  pass. An answer with status `206` or a `Content-Range` gets the `403`
  above, "scro: the response was partial …", whatever its body holds, before
  any other check of the answer. `range`, `if-range` and the other
  conditional request headers are refused on these hosts before the gate
  (section 4).
- **Why `403`:** botocore retries a `502` and a `503`
  (`botocore/data/_retry.json`, `botocore/retries/standard.py`; verified,
  and run for `503` in section 10, item 6). A retry of `CreateAccessKey`
  would mint another key.
- **What it does not stop:** a credential the agent registers by request
  (`CreateLoginProfile`, `UploadSSHPublicKey`), a trust policy opened to
  another account, a key minted but withheld, which stays in the account.
  The IAM policy on the stored key is the backstop for these (section 6).
- **Not on S3 or Secrets Manager:** an approved data read returns stored
  bytes, which may hold these words.
- Its C entry amends `PRODUCT.md` "Allowlist" with the wording C31 accepted
  (section 15).

## 9. Read-through fetch for the AWS gate

The mechanism; the shapes are `aws-gate.md` §8's lookups, plus the
`?ownershipControls` lookup that spar-11 §2 row 7 adds.

- **Signing.** `internal/fetch` signs a `sigv4` credential with the section
  4 signer, or the section 5 one for S3, through `Inject`; until step 5 the
  fetch refused the scheme (C51). The fetch builds every request header itself:
  `User-Agent: scro`, the content type its protocol fixes, `X-Amz-Target`
  for a JSON service, and the signer's headers.
- **The shape follows the URL host's table row.** A fetch on a table host
  must name a credential with the gate `aws`. Each `aws` fetch shape names
  its service model, so a path meant for Bedrock never matches an S3 object
  key. Off the table, `_FETCH_PATHS` globs match the path on any host the credential
  names.

| Protocol | Shape | Configured by |
|---|---|---|
| query (IAM, STS) | `POST`, path `/`, no query string. The body is a strict form: `&`-separated `name=value`, names of raw `A-Z a-z 0-9 - . _ ~` only, each once in any case, values of those and `%XX` escapes, so no raw `+`, exactly one `Action` on the list and one `Version` equal to the row's API version. Other parameters are free, as GraphQL variables are (proxy D29) | `SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS`, entries `iam:GetRole` |
| json (Secrets Manager, SSM) | `POST`, path `/`, no query string. `x_amz_target` is `{target prefix}.{Operation}` for an operation on the list. The body is a strict JSON object (proxy D40's decoder), members free | the same variable, `secretsmanager:GetResourcePolicy` |
| rest-json (Bedrock) | `GET`, no query string (proxy D116), path matching a glob of its service model | `SCRO_PROXY_GATE_AWS_FETCH_PATHS`, entries `bedrock:/logging/modelinvocations` |
| rest-xml (S3) | `GET`. The query is exactly one bare key, no `=`, from the subresource list. A canonical path (section 5) that names a bucket, path style or virtual-hosted, on a bucket or S3 host the credential names. Only `acl` takes an object key (`GetObjectAcl`): the others are bucket reads, and how S3 answers one on a key is unchecked | `SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES`, entries `policy`, `acl`, `publicAccessBlock`, `ownershipControls` |

- **Envelope.** `{credential_id, method, url, body_b64}` gains
  `x_amz_target`, a string. It is present exactly when the URL host is a
  json protocol row, and absent otherwise. The proxy sets the content type
  from the row (`application/x-www-form-urlencoded; charset=utf-8` for
  query, `application/x-amz-json-1.1` for json), so the envelope carries none
  (spar-11 §3, P10).
- **Expected bucket owner.** The envelope may carry `expected_bucket_owner`,
  12 ASCII digits, on an S3 subresource `GET` alone; malformed or on any
  other shape, `400`. The fetch sends it as `X-Amz-Expected-Bucket-Owner`,
  which the signer signs with the other headers, so S3 answers `403
  AccessDenied` instead of another account's policy, ACL or configuration
  (spar-13 §3 item 2). It is a header value, so neither the log line nor the
  `fetch.get` record carries it.
- **A floor the proxy keeps, whatever the configuration says.** `serve`
  stops on:
  - an operation that does not start with `Get`, `List` or `Describe`;
  - an operation on the never-fetch list. It is read from the gate's action
    table (`aws-gate.md` §2), not from the `sensitive` flag (spar-11 §1 item
    11). It holds the data reads of `secret.read`, `parameter.read` and
    `ssm.data_read`: Secrets Manager `GetSecretValue` and
    `BatchGetSecretValue`; SSM `GetParameter`, `GetParameters`,
    `GetParametersByPath`, `GetParameterHistory`, `GetCommandInvocation`,
    `ListCommandInvocations` and `GetDocument`. It holds the reads that
    mint, of `sts.credential_mint` and `ssm.credential_mint`: STS
    `GetSessionToken`, `GetFederationToken`, `GetDelegatedAccessToken` and
    `GetWebIdentityToken`, and SSM `GetAccessToken`. It also holds
    `ssm.snapshot_url`'s `GetDeployablePatchSnapshotForInstance`, a
    presigned link, and Secrets Manager `GetRandomPassword`. The gate
    classifies that last one as `read`, but its answer is a fresh secret.
    `aws_floor.json` also lists the reads whose output holds a secret member
    (`ssm:DescribeAssociation`, `ssm:GetMaintenanceWindowTask`,
    `ssm:GetPatchBaseline`, …), the `sts:AssumeRole` family, and the 18 EC2
    data-read and key-pair-mint operations (`ec2:CreateKeyPair`,
    `ec2:GetPasswordData`, …), 49 entries at botocore 1.44.15, and
    `sigv4.NeverFetch` is the whole list;
  - a subresource outside `acl`, `policy`, `policyStatus`,
    `publicAccessBlock` and `ownershipControls`, the S3 configuration reads
    `GET /{Bucket}?{key}` (`GetObjectAcl` adds the key path; verified in the
    S3 model's `requestUri`). `torrent`, for example, returns object data;
  - an operation on the never-fetch list in another case, such as
    `ssm:GetPARAMETER`, since the list matches ignoring case;
  - a service model the table does not hold, an operation entry whose
    service model is not a query or json one, an `aws` `_FETCH_PATHS` entry
    without its service prefix or with one that is not rest-json, a
    `_FETCH_QUERIES` for `aws`, or `_FETCH_OPERATIONS` or
    `_FETCH_SUBRESOURCES` for another gate.

  The fetch listener checks the operation and the subresource against the
  floor again on each fetch, so a list built past `config.Parse` cannot
  reach a never-fetch operation.

  The `Get` rule alone would not do: SSM `GetAccessToken` and STS
  `GetSessionToken` mint, so the list stays explicit. The gate's model
  script writes those rows' operations to `aws_floor.json`, and a Go test
  pins the list to that file.
- **Budget and audit: every AWS fetch is charged and recorded.** Proxy D117
  and D118 exempt a `POST` because it reaches only persisted GraphQL
  documents. An operation fetch reads account configuration, so the reason
  does not carry over (`aws-gate.md` §9 item 13). It takes a token from the
  gate's bucket (`_FETCH_GET_PER_MINUTE`; the name stays, and the glossary's
  "fetch budget" row adds operation fetches) and appends a new record kind
  before the secret opens: `fetch.call {kind, gate, credential_id, host,
  operation}`, with `operation` as `iam:GetRole`. An S3 subresource `GET`
  writes `fetch.get` with a new member, `subresource`. The member is absent
  from every other `fetch.get`, so stored records and vectors stay. `audit
  verify` learns both.
- **The mint guard** (section 8) applies to fetch answers too, a partial
  answer included. There it answers `502` "upstream answer withheld", as for
  any upstream failure, and the gate treats that as a failed lookup
  (`seam.md` §2).
- **Response headers** returned by a fetch add `x-amzn-requestid`,
  `x-amz-request-id` and `x-amzn-errortype`. The last carries a rest-json
  error code (smithy [restJson1](https://smithy.io/2.0/aws/protocols/aws-restjson1-protocol.html),
  read).
- **Amends proxy D116 for one shape:** the S3 subresource `GET`. D116 exists
  because a glob left the query unchecked. Here the whole query is one key
  from a closed list.

## 10. Seam changes

The proposed text, section by section of `proxy/docs/seam.md`. It folds in
when 5b builds it, with the gate side in the same commit (C10). Then the
answers to `aws-gate.md` §9.

### §1 Authorize call: replace the request example and the header bullet

```
{
  "request_id": "req_…",
  …
  "headers": { "content-type": "…", "x-amz-target": "…" },   // the forwarded set plus the gate's declared headers, lower-case names
  "body_b64": "…",
  "body_truncated": false,
  "body_sha256": "…",
  "signing": { "service": "bedrock", "region": "us-east-1", "service_model": "bedrock-runtime" }   // or null
}
```

> - `signing` is the row of the sigv4 host table for the URL's host
>   (`proxy/docs/design/aws-proxy.md` §3): the signing name as `service`,
>   the region, and the service model, botocore's service name. It is
>   non-null exactly when the gate is `aws`, and `null` for every other
>   gate. The gate classifies by `service_model` and never parses the host
>   for it. It is not part of `request_hash`, since it is a function of the
>   URL's host.
> - The forwarded header set is fixed: `accept`, `content-type`, … `range`.
>   Never `Authorization`. A gate may add declared headers (C5); the call
>   carries those the request has, and `request_hash` covers them, with the
>   label unchanged (C10). The AWS gate's declared headers are the names and
>   the one prefix in `proxy/docs/testdata/aws_headers.json`: `x-amz-target`,
>   then every input member of the service models at the pinned botocore
>   version whose `location` is `header` or `headers`, less the forwarded
>   set, `content-length`, the S3 Object Lambda headers (`x-amz-fwd-*`,
>   `x-amz-request-route`, `x-amz-request-token`), and the header members
>   that are secret members on the gate's reviewed list: the SSE-C key
>   headers (`x-amz-server-side-encryption-customer-*`,
>   `x-amz-copy-source-server-side-encryption-customer-*`), `x-amz-mfa` and
>   `x-amz-bucket-object-lock-token`. The rule reads that list, never the
>   models' `sensitive` flag. The flag marks the KMS key id header, which the
>   set keeps, and does not mark the lock token, which it drops (verified at
>   1.43.123). At botocore 1.44.15 these are:
>   `x-amz-target`, `x-amz-meta-*`, `cache-control`,
>   `content-disposition`, `content-language`, `content-md5`, `expires`,
>   `if-unmodified-since`, `x-amz-acl`, `x-amz-bucket-namespace`,
>   `x-amz-bucket-object-lock-enabled`,
>   `x-amz-bypass-governance-retention`, `x-amz-checksum-algorithm`,
>   `x-amz-checksum-crc32`, `x-amz-checksum-crc32c`,
>   `x-amz-checksum-crc64nvme`, `x-amz-checksum-md5`,
>   `x-amz-checksum-mode`, `x-amz-checksum-sha1`, `x-amz-checksum-sha256`,
>   `x-amz-checksum-sha512`, `x-amz-checksum-type`,
>   `x-amz-checksum-xxhash128`, `x-amz-checksum-xxhash3`,
>   `x-amz-checksum-xxhash64`, `x-amz-client-token`,
>   `x-amz-confirm-remove-self-bucket-access`, `x-amz-copy-source`,
>   `x-amz-copy-source-if-match`, `x-amz-copy-source-if-modified-since`,
>   `x-amz-copy-source-if-none-match`, `x-amz-copy-source-if-unmodified-since`,
>   `x-amz-copy-source-range`, `x-amz-create-session-mode`,
>   `x-amz-expected-bucket-owner`, `x-amz-grant-full-control`,
>   `x-amz-grant-read`, `x-amz-grant-read-acp`, `x-amz-grant-write`,
>   `x-amz-grant-write-acp`, `x-amz-if-match-initiated-time`,
>   `x-amz-if-match-last-modified-time`, `x-amz-if-match-size`,
>   `x-amz-max-parts`, `x-amz-metadata-directive`, `x-amz-mp-object-size`,
>   `x-amz-object-annotation-directive`, `x-amz-object-attributes`,
>   `x-amz-object-if-match`, `x-amz-object-lock-event-hold`,
>   `x-amz-object-lock-event-hold-duration-days`,
>   `x-amz-object-lock-event-hold-duration-years`,
>   `x-amz-object-lock-legal-hold`, `x-amz-object-lock-mode`,
>   `x-amz-object-lock-retain-until-date`, `x-amz-object-ownership`,
>   `x-amz-optional-object-attributes`, `x-amz-part-number-marker`,
>   `x-amz-rename-source`, `x-amz-rename-source-if-match`,
>   `x-amz-rename-source-if-modified-since`,
>   `x-amz-rename-source-if-none-match`,
>   `x-amz-rename-source-if-unmodified-since`, `x-amz-request-payer`,
>   `x-amz-sdk-checksum-algorithm`, `x-amz-server-side-encryption`,
>   `x-amz-server-side-encryption-aws-kms-key-id`,
>   `x-amz-server-side-encryption-bucket-key-enabled`,
>   `x-amz-server-side-encryption-context`,
>   `x-amz-skip-destination-validation`,
>   `x-amz-source-expected-bucket-owner`, `x-amz-storage-class`,
>   `x-amz-tagging`, `x-amz-tagging-directive`,
>   `x-amz-transition-default-minimum-object-size`,
>   `x-amz-website-redirect-location`, `x-amz-write-offset-bytes`,
>   `x-amzn-bedrock-accept`, `x-amzn-bedrock-guardrailidentifier`,
>   `x-amzn-bedrock-guardrailversion`,
>   `x-amzn-bedrock-performanceconfig-latency`,
>   `x-amzn-bedrock-projectidentifier`,
>   `x-amzn-bedrock-request-metadata`, `x-amzn-bedrock-service-tier`,
>   `x-amzn-bedrock-trace`. The proxy signs each one it sends. A declared
>   header that appears twice is refused with `400`, as a forwarded one is;
>   for the prefix, each distinct name under it is checked.
> - On a sigv4 host the proxy refuses, before the call, a request that
>   carries an `x-amz-*` or `x-amzn-bedrock-*` header that is not declared
>   and not one the proxy replaces (`x-amz-date`, `x-amz-content-sha256`,
>   `x-amz-security-token`). `x-amz-user-agent` is dropped. It refuses the
>   request rather than drop the header: without `x-amz-copy-source`, a
>   `CopyObject` becomes a `PutObject` of an empty body. Other headers
>   outside the set are dropped, as with any gate (proxy D23, D143).
> - On a sigv4 host the proxy also refuses query authentication, an
>   `aws-chunked` body, a `content-encoding` on any host but S3, a path or
>   query with no single canonical form, and a query string on a query or
>   json protocol host (`aws-proxy.md` §4). The gate never sees such a
>   request.
> - For the AWS gate, `body_b64` carries the Query protocol's form body
>   (`Action=…&Version=…`) and the JSON protocols' body, the bytes the agent
>   sent. The proxy parses neither. A body over 64 KiB arrives with
>   `body_truncated: true`.

### §1 Authorize call: replace the response example and add after the 200-status deny shapes

```
{ "decision": "allow", "credential_id": "github-acme", "request_hash": "…" }
{ "decision": "deny", "status": 403, "content_type": "application/json", "body": "…", "pending_approval": false }
```

> - `pending_approval` is required on every `deny` and absent from every
>   `allow`. It is the JSON boolean `true` when a pending approval names
>   this call as its request id, because the deny opened that approval or
>   joined it: an AWS ask refusal, or a GitHub hold that ended while its
>   approval was still pending (reason `waiting` in
>   `gate/apps/web/src/server/authorize/flow.ts`). Otherwise it is `false`,
>   on every other deny path too, the `no-gate` and `malformed` denies
>   included. A deny without it, with any value but `true` or `false`, or
>   an `allow` that carries it is an invalid answer: the proxy process
>   denies with 503 and attaches nothing. The proxy reads it only to order
>   its request table (§5).
> - A deny for a call whose `signing` is not null is never status 200. Its
>   `status` is 400 to 499 but not 429, which botocore's default retry mode
>   retries. Its `content_type`, `body` and code follow the protocol of the
>   host's table row exactly, and its body is at most 64 KiB of valid UTF-8:
>
>   | Protocol | `content_type` | `body` | `{code}` |
>   |---|---|---|---|
>   | query | `text/xml` | `<ErrorResponse xmlns="{xmlNamespace}"><Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error><RequestId>{request_id}</RequestId></ErrorResponse>` | `AccessDenied` or `ScroApprovalPending` |
>   | ec2 | `text/xml` | `<Response><Errors><Error><Code>{code}</Code><Message>{message}</Message></Error></Errors><RequestID>{request_id}</RequestID></Response>` | `AccessDenied` or `ScroApprovalPending` |
>   | json | `application/x-amz-json-{jsonVersion}` | a strict JSON object whose only members are the strings `__type` = `{code}` and `message` | `AccessDeniedException` or `ScroApprovalPending` |
>   | rest-json | `application/json` | the same object | `AccessDeniedException` or `ScroApprovalPending` |
>   | rest-xml | `application/xml` | `<Error><Code>{code}</Code><Message>{message}</Message><RequestId>{request_id}</RequestId></Error>` | `AccessDenied` or `ScroApprovalPending` |
>
>   `{xmlNamespace}` is the row's and `{request_id}` the call's own. A
>   message is 1 to 4096 Unicode code points once decoded (XML entities, or
>   JSON string escapes), with no control character but LF. In XML it is
>   text with `&`, `<` and `>` written as `&amp;`, `&lt;` and `&gt;`, and no
>   other entity: quotes go raw, and `&quot;` or `&apos;` is refused. The AWS
>   gate's `answers.ts` escapes exactly those three, then cuts the message to
>   at most 4096 characters, never inside an entity (`aws-gate.md` §5). Its
>   output is within the bound, since decoding only shortens it.
> - Any other deny for such a call fails closed with 503. That includes the
>   gate process's `no-gate` deny (`text/plain`, `scro: this gate process
>   runs no gate aws`) from a gate process that does not run `aws`, and its
>   `502` for a call it cannot decode. A `HEAD` deny is sent without its
>   body. The vectors are `proxy/docs/testdata/aws_denies.json`, which the AWS
>   gate's `answers.ts` vectors must match.

### §2 Read-through fetch: add after the `GET` paths bullet

Folded in with step 5, with section 9's precisions: the form's alphabet, a
name taking no escape, since one that decodes outside ASCII, such as
`Act%C4%B1on`, could fold to `Action`; a bucket on every S3 fetch and an
object key only for `acl`; the URL's host in lower case with no port; and
the partial answer.

> - For the AWS gate the fetch signs with the credential's `sigv4`
>   injection, and each shape names its service model
>   (`proxy/docs/design/aws-proxy.md` §9):
>   - an operation fetch, `POST /` with no query string, to a query or json
>     protocol host. Its operation is on
>     `SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS` (`iam:GetRole`,
>     `sts:GetCallerIdentity`, `secretsmanager:GetResourcePolicy`, …). For
>     query, the body is a strict form with that `Action` once and the
>     row's `Version` once; for json, the envelope's `x_amz_target` is
>     `{target prefix}.{Operation}` and the body a strict JSON object;
>   - a `GET` with no query string whose path matches an entry
>     `{service model}:{glob}` of `SCRO_PROXY_GATE_AWS_FETCH_PATHS`;
>   - an S3 `GET` whose query is exactly one bare key on
>     `SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES`. This is the one query string a
>     fetch `GET` may carry (amends proxy D116).
>
>   The envelope gains `x_amz_target`, present exactly when the URL host is
>   a json protocol host. The proxy sets the content type from the protocol.
>   `serve` stops on an operation that is not a `Get`, `List` or `Describe`
>   read, one that returns a secret, a credential or command output, or a
>   subresource outside `acl`, `policy`, `policyStatus`,
>   `publicAccessBlock` and `ownershipControls`.
> - Every AWS fetch, `POST` included, spends the gate's fetch budget, and
>   before it sends, appends `fetch.call` (an operation fetch) or `fetch.get`
>   (a `GET`, with `subresource` for the S3 shape) to the vault audit log.
>   The proxy withholds an IAM, STS or SSM answer that carries a new
>   credential (the mint guard) and answers `502` "upstream answer withheld".

### §5 Relay, "Request record": replace the first two bullets

> - **Request record.** For every authorize call, the proxy process keeps
>   every member of the call but the body (section 1: … `body_truncated`,
>   `signing`), plus when the call went out and whether it is still held.
>   A call answered `allow` leaves the table when it returns: no pending
>   approval needs it, since the allow either consumed the approval or had
>   none.
>   - Each record lives 1 h plus `SCRO_PROXY_GATE_TIMEOUT` from its call, so
>     it outlives every approval the call opened: the gate opens one during
>     the call, and a pending approval lives 1 h. When a later call joins the
>     approval, the approval names that call instead (C21), whose record is
>     younger.
>   - The table holds at most 16 384 records and 32 MiB, measured as
>     before. Past either bound it evicts the oldest record that is neither
>     held nor answered with `pending_approval: true`, then the oldest of
>     those. The newest record an approval names is the last of its calls to
>     go.

and in the `GET /v1/requests/{request_id}` example, after `"body_truncated":
false,`, add `"signing": {…} | null,`.

### Answers to `aws-gate.md` §9

Numbered as in its first draft (`c903913`). Its revision (`23718cb`)
renumbers them and adds five, each answered in this doc: the
`content-encoding` refusal (section 4), the approval seam member
(`pending_approval`, above), the `ceremonyChecks` text (below), the `%2F`
decision (section 4) and the `aws:CalledVia` deny (section 6).

The technical answers below are settled by spar-11 §3, which the gate PM
accepted.

| Item | Answer |
|---|---|
| 1. Body forwarded as today for `sigv4` | **Adopted.** No wire change. The seam text says what the body holds for AWS. Added: no query string on query and json hosts, so all parameters sit in the body (§4), and no request `content-encoding` but on S3 (spar-11 item 3). |
| 2. `x-amz-target` declared, signed, hashed, label kept | **Adopted.** |
| 3. Signing service and region on the call | **Settled on the proxy's shape** (spar-11 §2 row 1, P6). `signing.service_model` names the service model, since `bedrock` signs for two models, and the gate classifies by it. `signing` is always present and `null` off AWS, as the seam requires every field. |
| 4. S3 declared headers; never SSE-C keys or `x-amz-mfa` | **Settled on the rule** (spar-11 §2 row 3, P7). The set is every header member of the service models less those that are secret members on the reviewed list, never by the `sensitive` flag. That adds `x-amz-meta-*` (boto3 sends it for `Metadata`; verified), `x-amz-checksum-mode` (boto3 sends `ENABLED` on every `GetObject`; verified), the Bedrock `x-amzn-bedrock-*` headers (a dropped guardrail header would run `InvokeModel` without the guardrail; boto3 sends them, verified) and the rest of S3's. Left out: `x-amz-trailer` and `x-amz-decoded-content-length`, since `aws-chunked` is refused, and `x-amz-bucket-object-lock-token`, a token from AWS Support that the record would serve (spar-11 item 13). SSE-C keys and `x-amz-mfa` are never declared. 84 names and one prefix at 1.44.15. |
| 5. Refuse, not strip, an undeclared `x-amz-*` | **Adopted**, for `x-amz-*`, `x-amzn-*` and `smithy-protocol*` on every sigv4 host. This partly supersedes proxy D23 and D143 for the AWS gate: they drop a header outside the set, and here the request is refused. `x-amz-user-agent` and `x-amzn-trace-id` are dropped as SDK metadata; `amz-sdk-*` headers are also dropped. `smithy-protocol`, `x-amz-target` off `json`, CBOR `Accept` on any row, CBOR `Content-Type` off S3, and non-`/` RPC paths are refused with `400` (`aws_protocol`). |
| 6. Deny shape check | **Adopted and tightened.** The four shapes are byte templates, as `checkReportStatus` and `pktLines` in `internal/gate/deny.go` check git's report-status by its exact grammar, so the proxy needs no XML parser. The content type and the code pair with the host's protocol (spar-11 row 6). The query `xmlns` and the `RequestId` must equal the row's namespace and the call's id. The message has the bound and escaping above, which `answers.ts` matches (spar-11 row 5). Checked against botocore 1.42.63 on IAM, STS, Secrets Manager, SSM, both Bedrock services and S3: each template made one attempt and raised with the code and message intact, with `AccessDenied` or `AccessDeniedException` at 400 and at 403 in legacy and standard modes, and with `ScroApprovalPending` and the query `xmlns` at 403 in legacy, standard and adaptive modes. The same bodies at 429 made five attempts in legacy mode, and at 503 five in legacy and three in standard (verified). This agrees with the gate doc's 1.43.123 run. `botocore/parsers.py` reads `__type` for json and rest-json when `x-amzn-errortype` is absent (`BaseJSONParser._do_error_parse`, `RestJSONParser._inject_error_code`), and strips the XML namespace (`_node_tag`). The gate maps its 429 pending-cap deny to 403, which is what the checker requires. |
| 7. Query authentication refused by the proxy | **Adopted** (§4), gate or none, since a table host always has the gate. |
| 8. Fetch signs `sigv4` | **Adopted** (§9). |
| 9. The fetch shapes of `aws-gate.md` §8 | **Adopted.** Its lookups map onto §9's four shapes: query operations, the json operation, the Bedrock path, and the S3 subresources, `ownershipControls` among them (spar-11 row 7). Added: each shape names its service model, and the proxy keeps a never-fetch floor. |
| 10. Envelope carries `x-amz-target` and `content-type` | **Settled: derived** (spar-11 §2 row 4, P10). It carries `x_amz_target`. The content type comes from the host's protocol. |
| 11. Every AWS fetch budgeted and audited | **Adopted**, with `fetch.call` and the `subresource` member (§9). |
| 12. Record keeps `signing`; the page checks `request.signing` | **Adopted**, all three members (§12). |
| 13. Record keeps the declared headers | **Adopted.** The reviewed exclusions keep secrets out, `x-amz-bucket-object-lock-token` now among them. `x-amz-meta-*` values are the agent's own metadata, and the record serves them to the holder of the request id. |
| 14. Render model unchanged | **Agreed.** Nothing on the proxy side. |
| 15. Host table hosts; the AWS gate's hosts only for `aws` | **Adopted**, exactly the gate doc's hosts, the runtime host among them (spar-11 §3, G2/P5). |
| 16. Preset `aws` with the gate, placeholder pair and `sigv4.md` §6 lines | **Adopted, plus two setup lines** and `scro setup aws`'s `addressing_style = path` (§7). |
| 17. S3 signer handles the `aws-chunked` trailer body | **Settled: refused** (spar-11 §2 row 2, P8). A setup line turns it off (§5). The gate drops the item and the two framing headers. |
| 18. Host table vectors shared | **Adopted** (`sigv4_hosts.json`, §3). Also shared: `aws_headers.json`, `aws_denies.json`, and `aws_floor.json` (the mint guard markers and the never-fetch operations, §8 and §9), which the gate's model script writes. |

### The request id of an AWS approval (`aws-gate.md` §7, spar-11 G10)

Settled by spar-11 §3, G10: the AWS approval keeps C21. When a retry joins a
pending approval, the approval's request id moves to the latest call, and
the gate rebuilds the intent's `request.bodyHmac` from that call (C86). The
retry digest ties the two calls together, since their bodies differ only in
the idempotency tokens.

What this means for the proxy's request table:

- **The page always reads the latest call's record.** That record is younger
  than the approval, so its hour outlives the approval's. Only an approval
  no retry joined still names its opening call. For that one, the record
  lives 1 h from its call while the approval lives 1 h from its creation
  (`pendingTtlMs`, `gate/packages/core/src/approval.ts`), which comes a
  little later. Adding `SCRO_PROXY_GATE_TIMEOUT` to the record's lifetime
  covers that gap and keeps the table in arrival order, since the gate
  timeout bounds the call.
- **A lost record heals on the next retry.** If the named record is evicted,
  the page refuses the tap. The agent's next retry joins the approval, moves
  its id to a fresh record, and the tap works again.
- **Eviction still matters.** Eviction is oldest first, held or not
  (`internal/requests` `Table.Held`). Under the AWS gate every Bedrock invoke
  and every S3 list or head is a gated call. The count bound "covers a gated
  call a second for the whole hour" (`seam.md` §5), about 4.5 a second. An
  `aws s3 sync` opens 15 approvals per agent (`pendingApprovalsCap`,
  `flow.ts`) and gets a pending-cap deny for every object past that, which
  opens nothing. Thousands of those would evict the records the 15
  approvals name until the agent retried.
- **The changes:** allowed calls leave the table; the lifetime margin; and
  records that are held or answered with `pending_approval: true` are
  evicted last. `Recorder.Answered` takes the outcome (`allow`, a deny with
  a pending approval, other). After a join, the older call's record keeps
  its protection, but it is older than the newest one and goes first. The
  bounds stay. A flood of other denies can still evict a protected record,
  but only after every unprotected one has gone, and then the next retry
  heals it. Both cases deny the tap, which fails closed.

**Does moving the id break anything in the proxy? No.** Checked:

- **Record table.** `internal/requests` keys each record by its own call's
  request id. A `Record` holds no approval id, and `Held`, `Answered` and
  `Lookup` know nothing of approvals. A move creates no state the proxy must
  follow. The old call's record stays readable until its own hour or its
  eviction.
- **Record read.** `GET /v1/requests/{request_id}`
  (`internal/admin/requests.go` `requestRecord`) serves whatever valid id
  the page asks for. The page asks for the model's `request_id`, which the
  gate supplies, so it reads the latest call's record.
- **Relay.** It carries `approval.begin`'s model unread (`seam.md` §5). The
  model holds the moved id.
- **`/v1/verify-assertion`** (`internal/admin/verifyassertion.go`
  `assertionCheck`) checks a policy base version's stored assertion. An
  approval never reaches it, so it never sees a request id.
- **The page's record checks.** `recordChecks`
  (`internal/admin/assets/render-model.js`) compares the intent's `agentId`,
  `method`, `sentUrl`, `bodyHmac` and `bodyTruncated` with the record. The
  gate rebuilds `bodyHmac` from the call whose id the approval names, so
  the two agree. A retry whose URL differed would have another fingerprint
  and would not join.
- **One text is wrong.** `ceremonyChecks` (`internal/admin/assets/app.js`)
  tells the person whose record is gone to "let the agent retry, which opens
  a new approval". Under C21 the retry joins the pending approval and moves
  its id, for GitHub and AWS alike (spar-11 §2 row 8). The text becomes:
  "let the agent run the request again: the approval then names the new
  request, and this page can check it". That is part of step 2.
- **A gate-side race, not a proxy one.** If a retry moves the id after
  the page's `approval.begin` and before the tap, the page has checked the
  older record, which still exists. Whether `approval.finish` accepts a
  model whose id has since moved is the gate's rule (inference: the gate
  compares the finish against its stored intent).

### Also from `aws-gate.md` and spar-11

- **Truncated bodies** (`aws-gate.md` §3 step 4, spar-11 G13): a query,
  json or rest-json body past the gate's preview cap (`64 KiB` by default) is
  unclassified, but for the runtime calls, which ask. The proxy defaults
  `BodyPreviewLimit` to `64 KiB` (`1 MiB` on `github` and `azure`), configurable
  from `4 KiB` to `4 MiB` globally or per gate (C-github-body-preview,
  C-configurable-body-preview-cap).

## 11. sigv4.md's open questions under scro

**Settled by scro's approved decisions:**

- **#1, the control-plane host:** in the table and the preset, behind the
  AWS gate. `scro.md` §5, "Hard cases", names "the Bedrock jobs that take a
  `roleArn`" as `iam.pass_role`, and §14 phase 5 starts with "the Bedrock
  jobs that pass a `roleArn`". `sigv4.md` left the host out because no gate
  could classify those writes. `aws-gate.md` §2 now does
  (`bedrock.job_create`, `bedrock.spend_commit`, `bedrock.logging_write`,
  `bedrock.guardrail_write`).
- **#6, `StartAsyncInvoke`:** the gate's policy, as
  `bedrock.async_invoke`, `ask` (`aws-gate.md` §2), not the preset's
  `* /**`. Phase 5 puts Bedrock in the AWS gate (`scro.md` §13 item 4, §14),
  and spar-11 §3 G2/P5 puts the runtime host in it. A Bedrock key pair is
  one ciphertext from one preset, and C11 lets one credential carry only one
  gate, so the runtime host carries `aws`.
- **#7, `.env` pairing:** the intake covers it. `scro.md` §11 "Credential
  intake" lists `.env` files and `~/.aws` profiles as sources, `intake.md`
  §2 has the page join a profile's two keys, and section 6 fixes the joined
  ciphertext. The paste import joins the same two names.

**Engineering calls, decided here:**

- **#2, the placeholder key pair only:** yes. One pair serves every service
  in the table. The bearer placeholder serves Bedrock only, and only in SDKs
  that know `AWS_BEARER_TOKEN_BEDROCK` (`sigv4.md` §1, verified there). A
  second fake variable buys nothing, and a real bearer token left on the
  machine is still the leak the final setup step names. The placeholder stays
  `scro`, which boto3 and pydantic-ai accept (`sigv4.md` §1, verified there).
  `intake.md` §3 expects an AWS SDK to check the key's shape. botocore does
  not, and other SDKs are unchecked; the 5c e2e runs the AWS CLI too.
- **#4, the line-based scrub first, then measure:** yes. The hold-back is 63
  bytes, at most about one event of a stream (`sigv4.md` §2). A redaction
  inside an event fails closed through its CRC. Message-aligned release adds
  framing code before anyone has seen a lag. The live smoke measures it
  (section 14, step 10). If it lags, message-aligned release follows, as
  `sigv4.md` §2 describes.
- **#5, the key id inside the ciphertext:** yes. It costs nothing, keeps an
  account identifier (`sts:GetAccessKeyInfo` maps a key id to its account,
  `sigv4.md` §5) out of `state.json`, admin reads and the vault audit log,
  and keeps the injection without a `name`. Nothing needs it in plain text:
  the gate learns the account from its credential map and checks it with
  `GetCallerIdentity` (`aws-gate.md` §6, §8).

**Answered:** #3, `AKIA` keys only (C31); #8, the live smoke runs in David's
account as the IAM user `scro-smoke` (section 16).

## 12. Render model and request record members

Settled with the gate PM before either side builds (`aws-gate.md` §4 and
§9 items 14 and 15). On the proxy side:

| Member | From | Travels | The vault page |
|---|---|---|---|
| `signing.service`, `.region`, `.service_model` | the sigv4 host table, at the authorize call | call → request record → `GET /v1/requests/{id}` | **check:** equal to the intent's `request.signing`; a record with `signing` null refuses an intent that carries it |
| declared headers (`x-amz-target`, S3 ACL and copy headers, Bedrock headers) | the request | call `headers` → record `headers` | **own:** shown as the proxy's facts; for json protocols `x-amz-target` names the operation |
| `url`, `method`, `body_hmac` (C84), `body_truncated`, `agent_id`, `agent_addr`, `credential_ids`, `gate` | as today, from the call the approval names now (C21) | as today | as today (`vault-page-rendering.md` §2) |
| `held` | the table | as today | an AWS ask record reads `false`: "not waiting" |

- **Query-protocol operation: trust.** Every IAM and STS call is
  `POST https://{host}/`, and the operation sits in the body, which no
  record holds. The page could check it only if the signed intent carried
  the body bytes, so that the page could check them against the record's
  body hash. `aws-gate.md` §3, "Secret members: what the classifier never keeps", rules
  that out, since such bodies can hold secret members. This doc
  proposes no body member.
- **rest-json and rest-xml operations:** the page checks `sentUrl` byte for
  byte, as for GitHub. The operation that the method and path select is the
  classifier's, so it is trust.
- **`pending_approval`** stays in the proxy: the record and its read do not
  serve it.

## 13. Tests

- **Signer vectors** (`internal/sigv4`, pure). Inputs and the expected
  `Authorization` value, generated once with botocore's `SigV4Auth` and
  `S3SigV4Auth` at a fixed time with AWS's documentation example key, are
  committed as `proxy/docs/testdata/sigv4.json`. One per protocol: IAM
  `GetRole`, Secrets Manager `DescribeSecret` with `x-amz-target`, `Converse`
  with `%3A` in the path, `Converse` by the application inference profile
  ARN of section 4 (`%2F` inside the model segment, signed as `%252F`),
  `ListAsyncInvokes` with a query to re-encode, `InvokeModel` with guardrail
  headers, S3 `PutObject` with a key holding a space, `GetBucketPolicy`
  (`?policy`), `ListObjectsV2` virtual-hosted and path-style,
  `PutBucketPolicy` with its checksum headers, and an empty body.
- **Tables:** `sigv4_hosts.json` (section 3); a bucket segment and a `{b}`
  label with each reserved suffix of section 5; the secret parse (`ASIA`, no
  `:`, empty parts, a key id too short or too long); each refusal of section
  4: query authentication in each case, `aws-chunked` by each signal, a
  `gzip` `content-encoding` on IAM and on Bedrock but not on S3, an
  undeclared header such as `x-amz-foo`, the SSE-C key headers, `x-amz-mfa`,
  `x-amz-bucket-object-lock-token`, `x-amz-meta-a` twice in two cases,
  `+` in a query, `//` and `%2E`, a non-canonical S3 path, a query on IAM,
  a declared or `x-amz-*` name with a space before the colon, and `range`
  and each conditional header on IAM, STS and SSM but not elsewhere; and the
  object reads of section 8 against a subresource, `uploadId`, `x-id`,
  another method, a path with no key and another host, which are none.
- **Allowlist:** `%2F` inside a segment passes on both rest-json rows and is
  refused on S3, IAM and a host outside the table.
  `/model/{arn with %2F}/invoke-with-bidirectional-stream` is denied.
- **Declared headers and floors:** the Go declared list equals
  `aws_headers.json`, and the mint guard markers and the never-fetch
  operations equal `aws_floor.json`. The gate's model script writes both at
  its pin, from the models, the reviewed list and the action table.
- **Deny checker** (`internal/gate`). `aws_denies.json` holds each template
  accepted, a message with a raw quote accepted, and one of exactly 4096
  code points accepted. It holds one refusal per rule: status 200, 429 and
  500; a wrong content type, the `no-gate` `text/plain` deny among them; a
  code from the other protocol family; an extra JSON member; a duplicate
  key; a wrong `xmlns`; a `RequestId` of another call; a raw `<`; `&quot;`;
  a control character; a message of 4097 code points; and a body over
  64 KiB. The gate's `answers.ts` runs the same file.
- **`pending_approval`:** a deny without it, with `null`, `"true"` or `1`,
  and an `allow` carrying it each give 503 with nothing attached.
- **Fake upstream** (`httptest.NewTLSServer`): recomputes the canonical
  request from the bytes it received and fails on any mismatch, as
  `sigv4.md` §7, for each protocol. Its answers carry the key id, the secret
  and the signature, which must come back redacted. For each marker of
  section 8, an IAM, an STS and an SSM answer holding it as an XML element,
  and one holding it as a JSON key, each under both content types, must
  reach the client as the mint guard's `403`, with no byte of the original.
  A JSON answer with the name only inside an escaped string passes. An
  answer with status `206` or a `Content-Range` from those hosts gets the
  `403` too, marker or none. An S3 object stored as gzip, read whole,
  virtual-hosted, with `response-content-encoding` and with `Range`, reaches
  the client byte for byte with its `Content-Encoding`, `Content-Length` and
  checksum header, and the upstream request carries no `Accept-Encoding`. An
  encoded S3 subresource, `ListParts`, list, error or `PutObject` answer and
  an encoded Bedrock answer to a `Range` request get the `502`; without
  `Range` the Bedrock answer is decoded and scrubbed.
- **Request table:** an allowed call leaves; a record outlives a 1 h
  approval created up to the gate timeout after the call; under a flood of
  denies, held records and those with `pending_approval: true` are evicted
  last, the older of two protected calls first.
- **Fetch:** each shape accepted and refused, each never-fetch operation and
  subresource stopping `serve`, the budget charged on a `POST`, `fetch.call`
  and `subresource` written before the secret opens and accepted by
  `audit verify`.
- **5c, the joint e2e** (`aws-gate.md` §10): the proxy's part is the test
  build with `SCRO_PROXY_TEST_UPSTREAM` mapping each table host to a fake
  that verifies with botocore's own signer, independent of the Go one. Real
  boto3 and the AWS CLI run with the setup lines' environment and the config
  file `scro setup aws` writes. It checks: a `Converse` by inference profile
  ARN; the bidirectional stream route `403`; a locked vault `503`;
  `aws-chunked` with the setup line unset refused with its reason; an ask,
  then a retry that joins it, and the vault page's tap checked against the
  retry's record; no key, signature or header value in a log or the client's
  output. Never a real credential (`agent_docs/testing.md`). **The proxy's
  part is built** (C78): the fake AWS, `proxy/e2e/fake-aws/` (its
  `README.md` is the interface), which also holds the pinned client
  environment, with its self-test in proxy CI. The gate's scenarios are built
  too (C82, `gate/e2e/src/aws.test.ts`). The test build's hooks
  already reach the read-through fetch (`internal/server/server.go` passes
  `Dial` and `UpstreamRoots` to `fetch.New`).

## 14. Build plan

Each step lands on `main` with `make check` green. Sizes are not estimated.
Steps 2 and 5 change the seam. Step 2 landed with the gate's step 2
(`aws-gate.md` §10) in one commit (C10). Step 5 landed first on its own, and
the gate's step 9 builds against it, as agreed with the gate PM on
2026-11-02. spar-11 §4 lists what each step waits for.

**5b, proxy side**

1. **Host table and signer: built** (`9215c6a`, C32, C33). `internal/sigv4`: table, canonical request,
   secret parse, the vectors; standard library only, so no dependency entry.
   `store.SchemeSigV4`, the `credential.put` and `put_many` checks, and the
   gate rules through the table.
2. **Seam, authorize side: built** with the gate's step 2 (`988ccab`, C39–C45). `signing` on the call and the record, declared
   headers with the prefix and its repeat check, the refusals of section 4,
   the allowlist's `%2F` rule on rest-json rows, AWS-shaped refusals on table
   hosts, the AWS deny checker, `pending_approval`, the request table
   changes, the `ceremonyChecks` text. A credential on a table host that
   does not carry gate `aws` with `sigv4` injections, such as one stored
   before C32, is refused at request time, since the put checks never see
   it. `seam.md` §1 and §5, `formats.md` "Deny shapes". The GitHub gate sends `pending_approval` in the same
   commit.
3. **Inject and scrub: built** (`e4c1256`, C51). `Inject` signs `sigv4` after `allow`; `WireForms`
   adds the signature; the fake-upstream tests for query, json, rest-json
   and S3. The read-through fetch refuses `sigv4` until step 5.
4. **Mint guard: built** (`12d02d6`, C52). Buffering on the IAM, STS and SSM rows, the markers in
   both forms, the `403`. The guard on fetch answers comes with step 5.
5. **Seam, fetch side: built** (C73). Fetch signing, the operation fetch, service-scoped
   paths, the S3 subresource shape, the floor, `fetch.call` and
   `subresource`, `audit verify`, the mint guard on fetch answers.
   `seam.md` §2. The fake upstream is step 3's check, now
   `internal/testing/sigv4check`, and `TestAWSFetchSignsVectors` runs the
   section 13 vectors that fit a fetch shape.
6. **Preset and page: built** (`fdb9220`, C57–C59). The preset `aws` with
   host templates and `host_params`, the vault page form, setup lines,
   `dotenv.js` and the intake pairing, with `put_many` taking a new `aws`
   credential (C31). The form and the put checks refuse a `{b}` host with a
   reserved suffix (section 5). The intake e2e
   (`gate/e2e/src/intake.test.ts`) seals its AWS pair from the preset `aws`.
   Built with two choices this doc left open: the region setup lines hold
   the host param `{r}` where section 7 writes `{region}`, and S3's global
   hosts are the templates `s3.amazonaws.com` and `{b}.s3.amazonaws.com`,
   which the page fills only with `us-east-1`
   (`proxy/docs/testdata/host_templates.json`).
7. **S3 signer: built, its seam-free part** (`31b3a6d`, C35): the S3
   signing, `sigv4.AWSChunked`, `sigv4.ReservedBucket`, `sigv4.CheckTarget`
   for step 2's refusals, and the S3 vectors of section 13. Its fake
   upstream came with step 3.
8. **Docs and CE: done** (C67, C73). `docs/ARCHITECTURE.md`
   (injection, presets, forwarded and declared headers, refusals, the mint
   guard, the read-through fetch), `proxy/docs/deploy.md` "Running the preset `aws`" (the IAM policy
   backstop of section 6, the clock, `scro setup aws`), and a C entry for
   each section 15 decision. `seam.md` §1 and §5 and
   `formats.md` came with step 2, the glossary's mint guard row with step 4,
   and `seam.md` §2 and the operation fetch and fetch budget rows with step
   5. No check changed, so `proxy/AGENTS.md` stays.

**5c, the joint e2e:** section 13's part, with the gate's scenarios. The
proxy's part is built (C78): the fake AWS in `proxy/e2e/fake-aws/`, the
clients' uv environment, and `make fake-aws` in proxy CI's `e2e` job. The
gate's part is built (`fb9db01`, C82): the scenarios in
`gate/e2e/src/aws.test.ts`, their `seam-e2e.yml` steps, and the gate
round-trip measurement in `aws-gate.md` §1.

**After 5c**

9. **Live smoke** with David's account, by David: the IAM user
   `scro-smoke` and the bucket `scro-smoke-{account}-us-east-1` are set up,
   with the inline policy of section 6's backstop. The access key is created
   only for the smoke. One
   `converse` and one `converse_stream` against real Bedrock, an IAM
   `list-roles`, and one S3 put and get. Also one `Converse` with an
   `s3Location`, to see whether the `aws:CalledVia` deny of section 6 holds,
   and one STS call with `Accept: application/json`, to see which form its
   answer takes (spar-11 item 5). Also one `curl` of `ListAsyncInvokes`
   with raw `:` in its `submitTimeAfter` value: botocore signs a query as
   sent, so no vector confirms section 4's re-encoding. AWS checks the
   signature before the policy (inference), so `AccessDeniedException` means the
   canonical query matched and `SignatureDoesNotMatch` means it did not.
10. **Measure** the event-stream hold-back in that run (section 11, #4), and
    the gate round trip per inference call (spar-11 §3, G2).

## 15. Decisions to log when built

One C entry each, at the final rebase:

- The sigv4 host table: its hosts, the service model, the signing name and
  the region; no FIPS, dual-stack or other partition; and a table host
  carries the AWS gate. Partly supersedes the `sigv4.md` §3 exclusion of IAM
  and STS.
- The Bedrock runtime is in the AWS gate. Supersedes proxy D144 for Bedrock:
  its reason, that a round trip before each streamed model call would gate
  nothing, does not hold where the call can make the model read S3
  (spar-11 §1 item 1, §2 row 13).
- The scheme `sigv4`, the record `{key id}:{secret}`, long-term keys only
  (C31), the placeholder pair, the key id in the
  ciphertext.
- The refusals before the gate, among them a request `content-encoding` on
  every table host but S3, `smithy-protocol`, `x-amz-target` off `json`, CBOR
  `Accept` on any row, CBOR `Content-Type` off S3, non-`/` RPC paths, and
  refuse-not-strip for undeclared `x-amz-*`, `x-amzn-*` and `smithy-protocol*`
  headers (`x-amz-user-agent` and `x-amzn-trace-id` are dropped). Partly
  supersedes proxy D23 and D143 for the AWS gate.
- An encoded `/` inside one path segment is allowed on the rest-json rows of
  the sigv4 host table, and matched as one segment. Amends proxy D16 for
  those hosts only. Every Bedrock call by ARN encodes the ARN's `/`, and a
  deny rule's `*` still covers the whole segment.
- The declared-header rule for the AWS gate, read from the reviewed list of
  secret members, never the `sensitive` flag, and its shared file.
  The repeated-header refusal covers the prefix.
- `signing` on the authorize call and the request record.
- `pending_approval` on every deny, and the request table: allowed calls
  leave, the lifetime margin, and records with a pending approval are
  evicted last. The AWS gate keeps C21.
- The AWS deny templates and codes, the message bound and escaping.
- The S3 signer without `aws-chunked`, the setup line, and path style
  through `scro setup aws`, with per-bucket hosts optional.
- The mint guard, with each marker as an XML element and a JSON key. It
  amends `PRODUCT.md` "Allowlist" with the wording C31 accepted: "The allowlist denies any route whose response contains a new
  credential. Where one route serves many operations, as AWS's Query and
  JSON APIs do, the gate's locked actions deny them, and the proxy withholds
  any answer that carries a new credential."
- AWS read-through fetches: the shapes, the floor, budget and audit for
  every AWS fetch. Amends proxy D116 (the S3 subresource), D117 and D118
  (`POST` charged and audited).

## 16. Open questions for David

C31 answered P1 (`AKIA` keys only), P3 (option C: `put_many` takes a new
`aws` credential and never replaces one that carries a gate, which amends
C11) and P4 (the mint guard, with the wording of section 15). David
answered P2 on 2026-11-01: his own account, with the IAM user `scro-smoke`
(section 14, step 9). Under
`gate/AGENTS.md` "Locking an action", SSM `GetAccessToken` and
`CreateActivation` moved to the locked row `ssm.credential_mint`, since both
mint; `ssm.session` keeps `StartSession` and `ResumeSession` as `deny`. No
question remains open.
