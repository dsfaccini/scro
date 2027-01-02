"""Check that botocore reads the AWS refusal bodies as the gate means them.

Drives boto3 at the pinned botocore (gate/docs/design/aws-gate.md section 5,
"Refusal bodies") with a before-send handler that answers locally with each
accepted entry of proxy/docs/testdata/aws_denies.json, the bodies
src/server/aws/answers.ts writes, so no request leaves the machine. Checks:

- every entry, in legacy, standard and adaptive retry modes, makes exactly one
  attempt and raises ClientError with the entry's code and message;
- every entry's body with status 429 makes five attempts in legacy mode.

Retry delays are skipped. Exits nonzero on any mismatch. Runs by hand at each
botocore bump, never in CI:

    uv run --no-project --with botocore==1.44.15 --with boto3==1.44.15 \
        python -I gate/apps/web/scripts/check-aws-refusals.py

Note: when pinning a newer botocore, also verify SDK error-body parsing for
dual-protocol services (for example Smithy RPC v2 CBOR alongside JSON or
Query), since protocol negotiation changes can alter which parser reads the
refusal body.
"""

import json
import os
import pathlib
import sys
import types

for name in ("AWS_RETRY_MODE", "AWS_MAX_ATTEMPTS", "AWS_NEW_RETRIES_2026", "AWS_PROFILE"):
    os.environ.pop(name, None)
os.environ["AWS_CONFIG_FILE"] = os.devnull
os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull

import boto3
import botocore
import botocore.endpoint
from botocore.awsrequest import AWSResponse
from botocore.config import Config
from botocore.exceptions import ClientError

PIN = "1.44.15"
VECTORS = pathlib.Path(__file__).resolve().parents[4] / "proxy" / "docs" / "testdata" / "aws_denies.json"

# The vectors' hosts: the client's service and region, and one call on it.
HOSTS = {
    "iam.amazonaws.com": ("iam", "us-east-1", "ListRoles", "list_roles", {}),
    "sts.eu-west-1.amazonaws.com": ("sts", "eu-west-1", "GetCallerIdentity", "get_caller_identity", {}),
    "secretsmanager.us-east-1.amazonaws.com": ("secretsmanager", "us-east-1", "ListSecrets", "list_secrets", {}),
    "ssm.eu-west-1.amazonaws.com": ("ssm", "eu-west-1", "DescribeParameters", "describe_parameters", {}),
    "bedrock-runtime.us-east-1.amazonaws.com": ("bedrock-runtime", "us-east-1", "InvokeModel", "invoke_model",
                                                {"modelId": "m", "body": b"{}"}),
    "bedrock.us-west-2.amazonaws.com": ("bedrock", "us-west-2", "CreateModelCustomizationJob",
                                        "create_model_customization_job",
                                        {"jobName": "j", "customModelName": "c", "roleArn":
                                         "arn:aws:iam::123456789012:role/r", "baseModelIdentifier": "b",
                                         "trainingDataConfig": {"s3Uri": "s3://b/t"},
                                         "outputDataConfig": {"s3Uri": "s3://b/o"}}),
    "s3.us-east-1.amazonaws.com": ("s3", "us-east-1", "ListBuckets", "list_buckets", {}),
    "my-bucket.s3.eu-west-1.amazonaws.com": ("s3", "eu-west-1", "ListObjectsV2", "list_objects_v2",
                                             {"Bucket": "my-bucket"}),
}

# Legacy's retry sleep, the only one these calls reach.
botocore.endpoint.time = types.SimpleNamespace(sleep=lambda _seconds: None)

failures = []


def attempt(entry, status, mode):
    """Run the entry's call answering `status`; return the attempts and the error or None."""
    service, region, operation, method, params = HOSTS[entry["host"]]
    session = boto3.session.Session(aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
                                    aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                                    region_name=region)
    c = session.client(service, config=Config(retries={"mode": mode}))
    attempts = []

    def before_send(request, **_):
        attempts.append(request.url)
        raw = types.SimpleNamespace(stream=lambda **_: iter([entry["body"].encode()]))
        return AWSResponse(request.url, status, {"content-type": entry["content_type"]}, raw)

    c.meta.events.register("before-send", before_send)
    try:
        getattr(c, method)(**params)
    except ClientError as e:
        return attempts, operation, e
    return attempts, operation, None


def check(entry, mode):
    attempts, operation, e = attempt(entry, entry["status"], mode)
    where = f"{entry['name']} [{mode}]"
    if len(attempts) != 1:
        failures.append(f"{where}: {len(attempts)} attempts, want 1")
    if e is None:
        failures.append(f"{where}: no ClientError")
        return
    error = e.response.get("Error", {})
    if error.get("Code") != entry["code"]:
        failures.append(f"{where}: code {error.get('Code')!r}, want {entry['code']!r}")
    if error.get("Message") != entry["message"]:
        failures.append(f"{where}: message {error.get('Message')!r}, want {entry['message']!r}")
    if e.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != entry["status"]:
        failures.append(f"{where}: status {e.response.get('ResponseMetadata')}")
    printed = f"An error occurred ({entry['code']}) when calling the {operation} operation: {entry['message']}"
    if str(e) != printed:
        failures.append(f"{where}: prints {str(e)[:120]!r}")


def check_429(entry):
    attempts, _, e = attempt(entry, 429, "legacy")
    if len(attempts) != 5 or e is None:
        failures.append(f"{entry['name']} [legacy, 429]: {len(attempts)} attempts, error {e!r}; want 5 and ClientError")


def main():
    if botocore.__version__ != PIN:
        sys.exit(f"botocore {botocore.__version__}, want {PIN}")
    entries = json.loads(VECTORS.read_text())["accepted"]
    unknown = sorted({e["host"] for e in entries} - HOSTS.keys())
    if unknown:
        sys.exit(f"hosts with no call in HOSTS: {unknown}")
    for entry in entries:
        for mode in ("legacy", "standard", "adaptive"):
            check(entry, mode)
        check_429(entry)
    for f in failures:
        print("FAIL", f)
    print(f"{len(entries)} entries, 3 retry modes and legacy 429: {'FAIL' if failures else 'pass'}")
    sys.exit(1 if failures else 0)


main()
