"""Calls every canned answer of a running fake AWS with one botocore and
reports, per call, whether the answer parsed to the expected value and what
the fake recorded for it.

python clients.py READY_JSON boto3 runs them with boto3. python clients.py
READY_JSON awscli runs them with the AWS CLI's own botocore, then a few aws
commands: awscli 1.46 vendors botocore and aliases botocore to its copy on
import, so the two never share a process. Either prints the results as JSON."""

import io
import json
import os
import sys
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def client_env(ready: dict, world: dict, directory: Path) -> dict[str, str]:
    """The setup lines of proxy/docs/design/aws-proxy.md section 7, with the
    fake's key pair in place of the placeholder, and the config file
    scro setup aws writes."""
    config = directory / "aws-config"
    config.write_text("[default]\ns3 =\n    addressing_style = path\n")
    return {
        "AWS_ACCESS_KEY_ID": world["access_key_id"],
        "AWS_SECRET_ACCESS_KEY": world["secret_access_key"],
        "AWS_CA_BUNDLE": ready["ca_pem"],
        "AWS_DEFAULT_REGION": world["region"],
        "AWS_REGION": world["region"],
        "AWS_REQUEST_CHECKSUM_CALCULATION": "when_required",
        "AWS_STS_REGIONAL_ENDPOINTS": "regional",
        "AWS_CONFIG_FILE": str(config),
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_MAX_ATTEMPTS": "1",
        "AWS_RETRY_MODE": "standard",
    }


def calls(world: dict) -> list[tuple]:
    """(service, method, params, recorded operation, check): check takes the
    parsed answer and returns whether it holds what world.json says, or is
    the error code the call must get."""
    b, bare, missing = "scro-e2e-bucket", "scro-e2e-bare", world["missing_bucket"]
    role, deny = "scro-e2e-bedrock-role", "arn:aws:iam::123456789012:policy/scro-e2e-deny"
    minted = world["minted"]
    hello = "Hi"
    messages = [{"role": "user", "content": [{"text": hello}]}]
    text = world["converse_text"]
    new_key, body = "dir/new file.txt", b"written by the self-test\n"
    return [
        ("iam", "list_roles", {}, "iam:ListRoles", lambda r: [x["RoleName"] for x in r["Roles"]] == [role]),
        ("iam", "list_roles", {"PathPrefix": world["mint_guard_path_prefix"]}, "iam:ListRoles",
         lambda r: [x["RoleName"] for x in r["Roles"]] == ["scro-e2e-minted-role"]),
        ("iam", "get_role", {"RoleName": role}, "iam:GetRole",
         lambda r: r["Role"]["AssumeRolePolicyDocument"]["Statement"][0]["Principal"]["Service"] == "bedrock.amazonaws.com"),
        ("iam", "get_role", {"RoleName": "scro-e2e-nobody"}, "iam:GetRole", "NoSuchEntity"),
        ("iam", "list_attached_role_policies", {"RoleName": role}, "iam:ListAttachedRolePolicies",
         lambda r: [p["PolicyName"] for p in r["AttachedPolicies"]] == ["scro-e2e-allow"]),
        ("iam", "list_role_policies", {"RoleName": role}, "iam:ListRolePolicies",
         lambda r: r["PolicyNames"] == ["scro-e2e-role-inline"]),
        ("iam", "get_role_policy", {"RoleName": role, "PolicyName": "scro-e2e-role-inline"}, "iam:GetRolePolicy",
         lambda r: r["PolicyDocument"]["Statement"][0]["Effect"] == "Allow"),
        ("iam", "get_user_policy", {"UserName": "scro-e2e", "PolicyName": "scro-e2e-user-inline"}, "iam:GetUserPolicy",
         lambda r: r["PolicyDocument"]["Statement"][0]["Effect"] == "Deny"),
        ("iam", "get_group_policy", {"GroupName": "scro-e2e-group", "PolicyName": "scro-e2e-group-inline"},
         "iam:GetGroupPolicy", lambda r: r["PolicyDocument"]["Statement"][0]["Action"] == "s3:ListAllMyBuckets"),
        ("iam", "get_policy", {"PolicyArn": deny}, "iam:GetPolicy", lambda r: r["Policy"]["DefaultVersionId"] == "v2"),
        ("iam", "get_policy_version", {"PolicyArn": deny, "VersionId": "v2"}, "iam:GetPolicyVersion",
         lambda r: r["PolicyVersion"]["IsDefaultVersion"] and r["PolicyVersion"]["Document"]["Statement"][1]["Effect"] == "Deny"),
        ("iam", "create_access_key", {"UserName": "scro-e2e"}, "iam:CreateAccessKey",
         lambda r: r["AccessKey"]["SecretAccessKey"] == minted["secret_access_key"]),
        ("iam", "create_user", {"UserName": "scro-e2e-new"}, "iam:CreateUser", "NotImplemented"),
        ("sts", "get_caller_identity", {}, "sts:GetCallerIdentity", lambda r: r["Account"] == world["account"]),
        ("sts", "assume_role", {"RoleArn": "arn:aws:iam::123456789012:role/x", "RoleSessionName": "scro-e2e"}, "sts:AssumeRole",
         lambda r: r["Credentials"]["SessionToken"] == minted["session_token"]),
        ("bedrock", "list_foundation_models", {}, "bedrock:ListFoundationModels",
         lambda r: [m["modelId"] for m in r["modelSummaries"]] == [m["modelId"] for m in world["foundation_models"]]),
        ("bedrock", "get_model_invocation_logging_configuration", {}, "bedrock:GetModelInvocationLoggingConfiguration",
         lambda r: r["loggingConfig"]["s3Config"]["bucketName"] == b),
        ("bedrock", "create_model_customization_job",
         {"jobName": "scro-e2e-job", "customModelName": "scro-e2e-model", "roleArn": f"arn:aws:iam::123456789012:role/service-role/{role}",
          "baseModelIdentifier": "amazon.nova-2-lite-v1:0", "trainingDataConfig": {"s3Uri": f"s3://{b}/train.jsonl"},
          "outputDataConfig": {"s3Uri": f"s3://{b}/out/"}, "hyperParameters": {"epochCount": "1"}},
         "bedrock:CreateModelCustomizationJob", lambda r: r["jobArn"].startswith("arn:aws:bedrock:us-east-1:")),
        ("bedrock-runtime", "converse", {"modelId": "amazon.nova-2-lite-v1:0", "messages": messages}, "bedrock-runtime:Converse",
         lambda r: r["output"]["message"]["content"][0]["text"] == text),
        ("bedrock-runtime", "converse", {"modelId": world["inference_profile_arn"], "messages": messages},
         "bedrock-runtime:Converse", lambda r: r["stopReason"] == "end_turn"),
        ("s3", "list_buckets", {}, "s3:ListBuckets", lambda r: [x["Name"] for x in r["Buckets"]] == [b, bare]),
        ("s3", "get_bucket_policy", {"Bucket": b}, "s3:GetBucketPolicy",
         lambda r: json.loads(r["Policy"])["Statement"][0]["Sid"] == "OwnerOnly"),
        ("s3", "get_bucket_policy", {"Bucket": bare}, "s3:GetBucketPolicy", "NoSuchBucketPolicy"),
        ("s3", "get_bucket_policy", {"Bucket": missing}, "s3:GetBucketPolicy", "NoSuchBucket"),
        ("s3", "get_bucket_acl", {"Bucket": b}, "s3:GetBucketAcl", lambda r: r["Grants"][0]["Permission"] == "FULL_CONTROL"),
        ("s3", "get_object_acl", {"Bucket": b, "Key": "hello.txt"}, "s3:GetObjectAcl",
         lambda r: r["Owner"]["DisplayName"] == "scro-e2e"),
        ("s3", "get_public_access_block", {"Bucket": b}, "s3:GetPublicAccessBlock",
         lambda r: r["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] is True),
        ("s3", "get_public_access_block", {"Bucket": bare}, "s3:GetPublicAccessBlock", "NoSuchPublicAccessBlockConfiguration"),
        ("s3", "get_bucket_ownership_controls", {"Bucket": b}, "s3:GetBucketOwnershipControls",
         lambda r: r["OwnershipControls"]["Rules"][0]["ObjectOwnership"] == "BucketOwnerEnforced"),
        ("s3", "get_bucket_ownership_controls", {"Bucket": bare}, "s3:GetBucketOwnershipControls", "OwnershipControlsNotFoundError"),
        ("s3", "put_bucket_policy", {"Bucket": bare, "Policy": json.dumps({"Version": "2012-10-17", "Statement": []})},
         "s3:PutBucketPolicy", lambda r: r["ResponseMetadata"]["HTTPStatusCode"] == 204),
        ("s3", "get_bucket_policy", {"Bucket": bare}, "s3:GetBucketPolicy", lambda r: json.loads(r["Policy"])["Statement"] == []),
        ("s3", "get_object", {"Bucket": b, "Key": "hello.txt"}, "s3:GetObject",
         lambda r: r["Body"].read().decode() == world["buckets"][b]["objects"]["hello.txt"]),
        ("s3", "put_object", {"Bucket": b, "Key": new_key, "Body": body}, "s3:PutObject", lambda r: r["ETag"].startswith('"')),
        ("s3", "copy_object", {"Bucket": b, "Key": "copy.txt", "CopySource": {"Bucket": b, "Key": new_key}}, "s3:CopyObject",
         lambda r: r["CopyObjectResult"]["ETag"].startswith('"')),
        ("s3", "head_object", {"Bucket": b, "Key": "copy.txt"}, "s3:HeadObject", lambda r: r["ContentLength"] == len(body)),
        ("s3", "list_objects_v2", {"Bucket": b}, "s3:ListObjectsV2",
         lambda r: [o["Key"] for o in r["Contents"]] == ["copy.txt", new_key, "hello.txt"]),
        ("s3", "delete_object", {"Bucket": b, "Key": "copy.txt"}, "s3:DeleteObject",
         lambda r: r["ResponseMetadata"]["HTTPStatusCode"] == 204),
        ("s3", "get_object", {"Bucket": b, "Key": "copy.txt"}, "s3:GetObject", "NoSuchKey"),
        ("s3", "get_bucket_versioning", {"Bucket": b}, None, "NotImplemented"),
        ("secretsmanager", "get_secret_value", {"SecretId": "scro-e2e-secret"}, "secretsmanager:GetSecretValue",
         lambda r: r["SecretString"] == world["secrets"]["scro-e2e-secret"]["value"]),
        ("secretsmanager", "get_secret_value", {"SecretId": "scro-e2e-nothing"}, "secretsmanager:GetSecretValue",
         "ResourceNotFoundException"),
        ("secretsmanager", "get_resource_policy", {"SecretId": "scro-e2e-secret"}, "secretsmanager:GetResourcePolicy",
         lambda r: json.loads(r["ResourcePolicy"])["Statement"][0]["Effect"] == "Allow"),
        ("secretsmanager", "get_resource_policy", {"SecretId": "scro-e2e-secret-no-policy"}, "secretsmanager:GetResourcePolicy",
         lambda r: "ResourcePolicy" not in r),
        ("ssm", "get_parameter", {"Name": "/scro-e2e/db-password", "WithDecryption": True}, "ssm:GetParameter",
         lambda r: r["Parameter"]["Value"] == world["parameters"]["/scro-e2e/db-password"]["value"]),
        ("ssm", "get_parameter", {"Name": "/scro-e2e/nothing"}, "ssm:GetParameter", "ParameterNotFound"),
        ("ssm", "send_command",
         {"DocumentName": "AWS-RunShellScript", "InstanceIds": [world["instance_id"]], "Parameters": {"commands": ["true"]}},
         "ssm:SendCommand", lambda r: r["Command"]["InstanceIds"] == [world["instance_id"]]),
    ]  # fmt: skip


def new_records(path: Path, seen: int) -> list[dict]:
    lines = path.read_text().splitlines()
    return [json.loads(line) for line in lines[seen:]]


def run(make_client, ready: dict, world: dict) -> list[dict]:
    """One result per call: its name, whether the answer held, and the
    records the call left."""
    from botocore.exceptions import ClientError

    requests = Path(ready["requests"])
    results = []
    clients = {}
    for service, method, params, operation, check in calls(world):
        client = clients.setdefault(service, make_client(service))
        seen = len(requests.read_text().splitlines())
        name = f"{service}.{method}({', '.join(f'{k}={v!r}' for k, v in params.items() if k != 'messages')})"
        try:
            answer = getattr(client, method)(**params)
            ok, detail = (check(answer), "") if callable(check) else (False, f"no error, wanted {check}")
        except ClientError as e:
            code = e.response["Error"]["Code"]
            ok, detail = (code == check, code)
        except Exception as e:  # a parse failure is the finding
            ok, detail = False, f"{type(e).__name__}: {e}"
        results.append({"name": name, "operation": operation, "ok": ok, "detail": detail,
                        "records": new_records(requests, seen)})  # fmt: skip
    return results


# aws commands as an agent runs them, each with what its output must hold.
COMMANDS = [
    (["sts", "get-caller-identity"], "123456789012"),
    (["iam", "list-roles"], "scro-e2e-bedrock-role"),
    (["s3", "ls"], "scro-e2e-bare"),
    (["s3api", "get-bucket-policy", "--bucket", "scro-e2e-bucket"], "OwnerOnly"),
    (["s3", "cp", "s3://scro-e2e-bucket/hello.txt", "-"], "hello from the fake S3"),
    (["bedrock", "list-foundation-models"], "amazon.nova-2-lite-v1:0"),
    (["secretsmanager", "get-secret-value", "--secret-id", "scro-e2e-secret"], "scro-e2e-secret-value-never-real"),
    (["ssm", "get-parameter", "--name", "/scro-e2e/db-password"], "scro-e2e-parameter-value-never-real"),
]


def run_commands(ready: dict, world: dict) -> list[dict]:
    from awscli.clidriver import create_clidriver

    requests = Path(ready["requests"])
    args = ["bedrock-runtime", "converse", "--model-id", world["inference_profile_arn"],
            "--messages", json.dumps([{"role": "user", "content": [{"text": "Hi"}]}])]  # fmt: skip
    results = []
    for argv, want in [*COMMANDS, (args, world["converse_text"])]:
        seen = len(requests.read_text().splitlines())
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="utf-8", write_through=True)
        with redirect_stdout(out):
            code = create_clidriver().main(argv)
        printed = raw.getvalue().decode()
        results.append({"name": "aws " + " ".join(argv[:2]), "ok": code == 0 and want in printed,
                        "detail": f"exit {code}", "records": new_records(requests, seen)})  # fmt: skip
    return results


def main() -> None:
    ready = json.loads(Path(sys.argv[1]).read_text())
    world = json.loads(Path(ready["world"]).read_text())
    os.environ.update(client_env(ready, world, Path(ready["requests"]).parent))
    import direct

    direct.route_to(ready)
    if sys.argv[2] == "boto3":
        import boto3
        import botocore

        results = run(boto3.client, ready, world)
    else:
        import awscli  # noqa: F401  (before botocore: it aliases botocore to its own copy)
        import botocore
        import botocore.session

        results = run(botocore.session.get_session().create_client, ready, world) + run_commands(ready, world)
    print(json.dumps({"botocore": botocore.__version__, "results": results}))


if __name__ == "__main__":
    main()
