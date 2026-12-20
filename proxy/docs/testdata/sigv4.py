"""Writes sigv4.json beside this file: the signer vectors of
proxy/docs/design/aws-proxy.md section 13, signed by botocore's SigV4Auth,
and by its S3SigV4Auth for S3.

Each vector starts from what boto3 sends for one call, captured by a
before-send handler that raises, so nothing leaves the machine. The clients
run with AWS_REQUEST_CHECKSUM_CALCULATION=when_required, the setup line of
section 7, so S3 sends no aws-chunked body. Its headers keep only those the
proxy process sends: the client's Authorization, X-Amz-Date,
X-Amz-Content-SHA256, amz-sdk-*, Content-Length and Expect go, and
User-Agent, which no signature covers, is fixed so the file does not name the
machine that made it. botocore then signs that request at a fixed time with
the example key pair of AWS's IAM documentation
(https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html),
with the signing name and region the client's own signature used. An S3
vector also keeps the x-amz-content-sha256 value S3SigV4Auth set.

Run from the repository root, with network access for uv:

    uv run --no-project --with boto3==1.43.123 --with botocore==1.43.123 \
        python -I proxy/docs/testdata/sigv4.py
"""

import datetime
import hashlib
import json
import os
import re
from unittest import mock

for name in list(os.environ):
    if name.startswith("AWS_"):
        del os.environ[name]
os.environ["AWS_CONFIG_FILE"] = os.devnull
os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
os.environ["AWS_REQUEST_CHECKSUM_CALCULATION"] = "when_required"

import boto3  # noqa: E402
import botocore  # noqa: E402
from botocore.auth import S3SigV4Auth, SigV4Auth  # noqa: E402
from botocore.awsrequest import AWSRequest  # noqa: E402
from botocore.config import Config  # noqa: E402
from botocore.credentials import Credentials  # noqa: E402

BOTOCORE = "1.43.123"
KEY_ID = "AKIAIOSFODNN7EXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
TIME = datetime.datetime(2026, 11, 1, 12, 34, 56)
USER_AGENT = f"Boto3/{BOTOCORE} Botocore/{BOTOCORE}"
DROPPED = {
    "authorization", "x-amz-date", "x-amz-content-sha256", "amz-sdk-invocation-id", "amz-sdk-request",
    "content-length", "expect",
}
SCOPE = re.compile(r"Credential=[^/]+/\d{8}/([^/]+)/([^/]+)/aws4_request")


class Captured(Exception):
    def __init__(self, request):
        self.request = request


def capture(request, **_):
    raise Captured(request)


def text(v):
    return v.decode() if isinstance(v, bytes) else str(v)


def vector(name, service, region, operation, edit=None, addressing=None, **params):
    client = boto3.client(
        service,
        region_name=region,
        aws_access_key_id=KEY_ID,
        aws_secret_access_key=SECRET,
        config=Config(
            retries={"max_attempts": 1, "mode": "standard"},
            s3={"addressing_style": addressing} if addressing else None,
        ),
    )
    client.meta.events.register("before-send", capture)
    try:
        getattr(client, operation)(**params)
        raise SystemExit(f"{name}: the call was not captured")
    except Captured as c:
        sent = c.request
    signing_region, signing_name = SCOPE.search(text(sent.headers["Authorization"])).groups()
    headers = {k.lower(): text(v) for k, v in sent.headers.items() if k.lower() not in DROPPED}
    headers["user-agent"] = USER_AGENT
    if edit:
        edit(headers)
    body = sent.body or b""
    if hasattr(body, "read"):
        body = body.read()
    if isinstance(body, str):
        body = body.encode()

    req = AWSRequest(method=sent.method, url=sent.url, headers=headers, data=body)
    signer = S3SigV4Auth if service == "s3" else SigV4Auth
    auth = signer(Credentials(KEY_ID, SECRET), signing_name, signing_region)
    with mock.patch("botocore.auth.get_current_datetime", return_value=TIME):
        auth.add_auth(req)
    authorization = req.headers["Authorization"]
    del req.headers["Authorization"]
    canonical = auth.canonical_request(req)
    to_sign = auth.string_to_sign(req, canonical)
    signature = auth.signature(to_sign, req)
    assert authorization.endswith("Signature=" + signature), name
    s3 = {}
    if service == "s3":
        s3["x_amz_content_sha256"] = req.headers["X-Amz-Content-SHA256"]
        assert s3["x_amz_content_sha256"] == hashlib.sha256(body).hexdigest(), name
    return {
        "name": name,
        "service_model": service,
        "signing_name": signing_name,
        "region": signing_region,
        "method": sent.method,
        "url": sent.url,
        "headers": headers,
        "body": body.decode(),
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "canonical_request": canonical,
        "string_to_sign": to_sign,
        "authorization": authorization,
        "signature": signature,
        **s3,
    }


def spaced(headers):
    headers["accept"] = "application/json,   */*"
    headers["x-amzn-bedrock-trace"] = "ENABLED  "


def main():
    assert botocore.__version__ == BOTOCORE, botocore.__version__
    invoke = dict(
        modelId="us.amazon.nova-2-lite-v1:0",
        body=b'{"inputText":"hello"}',
        contentType="application/json",
        accept="application/json",
        guardrailIdentifier="gr-abc123",
        guardrailVersion="1",
        trace="ENABLED",
    )
    hello = [{"role": "user", "content": [{"text": "hello"}]}]
    policy = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*",'
        '"Resource":"arn:aws:s3:::my-bucket/*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}'
    )
    vectors = [
        vector("IAM GetRole: query, global host", "iam", "eu-west-1", "get_role", RoleName="cram-smoke-role"),
        vector("STS GetCallerIdentity: query, regional host", "sts", "eu-west-1", "get_caller_identity"),
        vector(
            "Secrets Manager DescribeSecret: json, x-amz-target",
            "secretsmanager", "eu-west-1", "describe_secret", SecretId="prod/db",
        ),
        vector("SSM DescribeParameters: json", "ssm", "us-east-1", "describe_parameters", MaxResults=10),
        vector(
            "Converse: %3A in the model segment, signed as %253A",
            "bedrock-runtime", "us-east-1", "converse", modelId="us.amazon.nova-2-lite-v1:0", messages=hello,
        ),
        vector(
            "Converse by application inference profile ARN: %2F inside one segment, signed as %252F",
            "bedrock-runtime", "us-east-1", "converse",
            modelId="arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123", messages=hello,
        ),
        vector(
            "ListAsyncInvokes: a query to sort, with %3A in a value",
            "bedrock-runtime", "us-east-1", "list_async_invokes",
            submitTimeAfter=datetime.datetime(2026, 10, 1, tzinfo=datetime.timezone.utc),
            maxResults=10, sortOrder="Ascending", statusEquals="Completed",
        ),
        vector("InvokeModel with guardrail headers", "bedrock-runtime", "us-west-2", "invoke_model", **invoke),
        vector(
            "InvokeModel, header values with runs of spaces and a trailing space (edited by hand)",
            "bedrock-runtime", "us-west-2", "invoke_model", edit=spaced, **invoke,
        ),
        vector(
            "GetModelInvocationLoggingConfiguration: control plane, empty body",
            "bedrock", "us-west-2", "get_model_invocation_logging_configuration",
        ),
        vector(
            "S3 PutObject, path-style: a key holding a space, signed as sent",
            "s3", "eu-west-1", "put_object", addressing="path", Bucket="my-bucket", Key="a/b c.txt", Body=b"hello",
        ),
        vector(
            "S3 GetBucketPolicy, virtual-hosted on the global host: ?policy, signed as policy=",
            "s3", "us-east-1", "get_bucket_policy", addressing="virtual", Bucket="my-bucket",
        ),
        vector(
            "S3 ListObjectsV2, virtual-hosted",
            "s3", "eu-west-1", "list_objects_v2", addressing="virtual", Bucket="my-bucket", Prefix="logs/",
        ),
        vector(
            "S3 ListObjectsV2, path-style",
            "s3", "eu-west-1", "list_objects_v2", addressing="path", Bucket="my-bucket", Prefix="logs/",
        ),
        vector(
            "S3 PutBucketPolicy, path-style on the global host: its checksum headers signed",
            "s3", "us-east-1", "put_bucket_policy", addressing="path", Bucket="my-bucket", Policy=policy,
        ),
    ]
    out = {
        "description": (
            "SigV4 signer vectors (proxy/docs/design/aws-proxy.md section 13), written by sigv4.py: "
            f"requests boto3 {BOTOCORE} sends with AWS_REQUEST_CHECKSUM_CALCULATION=when_required, cut to "
            f"the headers the proxy process sends, signed by botocore {BOTOCORE}'s SigV4Auth, or "
            "S3SigV4Auth for S3, at time with access_key_id and secret_access_key, AWS's documentation "
            "example pair. The credential's secret is {access_key_id}:{secret_access_key}. body is the raw "
            "body as UTF-8. x_amz_content_sha256, on S3 vectors only, is the header value S3SigV4Auth set."
        ),
        "access_key_id": KEY_ID,
        "secret_access_key": SECRET,
        "time": TIME.strftime("%Y%m%dT%H%M%SZ"),
        "vectors": vectors,
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sigv4.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")


main()
