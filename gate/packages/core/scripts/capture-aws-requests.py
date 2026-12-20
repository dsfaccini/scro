"""Capture real botocore requests for the AWS gate's tests.

Drives boto3 at the pinned botocore (gate/docs/design/aws-gate.md section 3,
"Tests") with a before-send handler that answers locally, so no request
leaves the machine. Writes src/aws/aws-requests.fixture.json. Runs by hand,
never in CI:

    uv run --no-project --with botocore==1.44.15 --with boto3==1.44.15 \
        python -I gate/packages/core/scripts/capture-aws-requests.py

Each entry keeps the method, the URL as sent and every header but the ones
the proxy process replaces or never forwards; the tests filter the rest to
the forwarded and declared set, as the proxy does.
"""

import base64
import datetime
import json
import pathlib
import sys

import boto3
import botocore
from botocore.awsrequest import AWSResponse
from botocore.config import Config

PIN = "1.44.15"
OUT = pathlib.Path(__file__).resolve().parent.parent / "src" / "aws" / "aws-requests.fixture.json"
DROPPED = {"authorization", "x-amz-date", "x-amz-security-token", "x-amz-content-sha256", "content-length",
           "amz-sdk-invocation-id", "amz-sdk-request", "x-amz-user-agent", "expect"}
ARN_PROFILE = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123"

captured = []


class Stop(Exception):
    pass


def client(service, region="us-east-1", **config):
    s = boto3.session.Session(aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
                              aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                              region_name=region)
    c = s.client(service, config=Config(request_checksum_calculation="when_required",
                                        retries={"max_attempts": 1}, **config))
    name = c.meta.service_model.service_name

    def before_send(request, **_):
        body = request.body
        if body is None:
            body = b""
        elif isinstance(body, str):
            body = body.encode()
        elif not isinstance(body, bytes):
            body = body.read()
        headers = {}
        for k, v in request.headers.items():
            k = k.lower()
            if k in DROPPED:
                continue
            headers[k] = v.decode() if isinstance(v, bytes) else v
        headers["user-agent"] = "Botocore/" + PIN
        captured.append({"service_model": name, "method": request.method, "url": request.url,
                         "headers": dict(sorted(headers.items())),
                         "body_b64": base64.urlsafe_b64encode(body).decode().rstrip("=")})
        raise Stop()

    c.meta.events.register("before-send", before_send)
    return c


def call(name, c, operation, /, refused=None, **params):
    """One capture. `refused` names the Unclassified code the readers must give it."""
    before = len(captured)
    try:
        getattr(c, operation)(**params)
    except Stop:
        pass
    if len(captured) != before + 1:
        sys.exit(f"{name}: expected one request")
    entry = {"name": name, "operation": c.meta.service_model.operation_model(
        c.meta.method_to_api_mapping[operation]).name}
    if refused is not None:
        entry["refused"] = refused
    captured[-1] = {**entry, **captured[-1]}


def main():
    if botocore.__version__ != PIN:
        sys.exit(f"botocore {botocore.__version__}, want {PIN}")
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                                 "Resource": "*"}]})

    iam = client("iam")
    call("iam PutRolePolicy", iam, "put_role_policy", RoleName="ci", PolicyName="p", PolicyDocument=policy)
    call("iam CreatePolicy", iam, "create_policy", PolicyName="p", PolicyDocument=policy, Path="/team/")
    call("iam ListRoles", iam, "list_roles", PathPrefix="/", MaxItems=10)
    call("iam CreateUser with Tags", iam, "create_user", UserName="bob",
         Tags=[{"Key": "team", "Value": "a b"}, {"Key": "env", "Value": "dev"}])
    call("iam GetRole", iam, "get_role", RoleName="ci")
    call("iam AcquireRole", iam, "acquire_role", TemplateArn="arn:aws:iam::aws:role-template/t",
         ReplacementValues={"Bucket": {"Values": ["b1"]}, "Prefix": {"Values": ["p/", "q/"]}})
    call("iam CreateRole with an empty Tags list", iam, "create_role", RoleName="r",
         AssumeRolePolicyDocument=policy, Tags=[])

    sts = client("sts")
    call("sts GetCallerIdentity", sts, "get_caller_identity")
    call("sts AssumeRole", sts, "assume_role", RoleArn="arn:aws:iam::123456789012:role/r", RoleSessionName="ci-session",
         PolicyArns=[{"arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}])

    sm = client("secretsmanager")
    call("secretsmanager PutSecretValue", sm, "put_secret_value", SecretId="prod/db", SecretString="hunter2")
    call("secretsmanager GetSecretValue", sm, "get_secret_value", SecretId="prod/db")
    call("secretsmanager BatchGetSecretValue by filter", sm, "batch_get_secret_value",
         Filters=[{"Key": "name", "Values": ["prod/"]}])
    call("secretsmanager ListSecrets", sm, "list_secrets", MaxResults=5)
    call("secretsmanager GetRandomPassword", sm, "get_random_password")

    ssm = client("ssm")
    call("ssm GetParameter", ssm, "get_parameter", Name="/app/db", WithDecryption=True)
    call("ssm GetParameters", ssm, "get_parameters", Names=["/a", "/b"])
    call("ssm SendCommand", ssm, "send_command", DocumentName="AWS-RunShellScript", InstanceIds=["i-0abc"],
         Parameters={"commands": ["echo hi"]}, ServiceRoleArn="arn:aws:iam::123456789012:role/ssm")
    call("ssm PutParameter with Tags", ssm, "put_parameter", Name="/app/x", Value="v", Type="SecureString",
         Tags=[{"Key": "team", "Value": "a"}])
    call("ssm DescribeParameters", ssm, "describe_parameters")

    bedrock = client("bedrock")
    call("bedrock CreateModelCustomizationJob", bedrock, "create_model_customization_job", jobName="j",
         customModelName="m", roleArn="arn:aws:iam::123456789012:role/r", baseModelIdentifier="amazon.titan",
         trainingDataConfig={"s3Uri": "s3://b/train"}, outputDataConfig={"s3Uri": "s3://b/out"},
         hyperParameters={"epochCount": "1"})
    call("bedrock GetFoundationModel", bedrock, "get_foundation_model", modelIdentifier="anthropic.claude-v2")
    call("bedrock ListFoundationModels", bedrock, "list_foundation_models", byProvider="Anthropic",
         byOutputModality="TEXT")
    call("bedrock GetInferenceProfile by ARN", bedrock, "get_inference_profile",
         inferenceProfileIdentifier=ARN_PROFILE)
    call("bedrock GetModelInvocationLoggingConfiguration", bedrock, "get_model_invocation_logging_configuration")
    call("bedrock DeleteCustomModel by ARN", bedrock, "delete_custom_model",
         modelIdentifier="arn:aws:bedrock:us-east-1:123456789012:custom-model/amazon.titan/abc")
    call("bedrock ListModelCustomizationJobs", bedrock, "list_model_customization_jobs",
         creationTimeAfter=datetime.datetime(2026, 1, 2, tzinfo=datetime.timezone.utc), maxResults=5)

    runtime = client("bedrock-runtime")
    messages = [{"role": "user", "content": [{"text": "hi"}]}]
    call("bedrock-runtime Converse", runtime, "converse", modelId="anthropic.claude-v2", messages=messages)
    call("bedrock-runtime Converse by inference profile ARN", runtime, "converse", modelId=ARN_PROFILE,
         messages=messages)
    call("bedrock-runtime Converse with s3Location", runtime, "converse", modelId="anthropic.claude-v2",
         messages=[{"role": "user", "content": [{"document": {"format": "pdf", "name": "d", "source": {
             "s3Location": {"uri": "s3://other-bucket/secret.pdf", "bucketOwner": "210987654321"}}}}]}])
    call("bedrock-runtime InvokeModel", runtime, "invoke_model", modelId="anthropic.claude-v2",
         body=b'{"prompt": "hi"}', contentType="application/json", accept="application/json")
    call("bedrock-runtime ConverseStream", runtime, "converse_stream", modelId="anthropic.claude-v2",
         messages=messages, inferenceConfig={"maxTokens": 10, "temperature": 0.5})
    call("bedrock-runtime CountTokens", runtime, "count_tokens", modelId="anthropic.claude-v2",
         input={"converse": {"messages": messages}})
    call("bedrock-runtime ApplyGuardrail", runtime, "apply_guardrail", guardrailIdentifier="g1",
         guardrailVersion="1", source="INPUT", content=[{"text": {"text": "hi"}}])
    call("bedrock-runtime Converse with additionalModelRequestFields", runtime, "converse",
         modelId="anthropic.claude-v2", messages=messages, additionalModelRequestFields={"top_k": 5, "x": [None, True]})

    s3 = client("s3")
    s3path = client("s3", s3={"addressing_style": "path"})
    call("s3 ListBuckets", s3, "list_buckets")
    call("s3 ListObjectsV2", s3, "list_objects_v2", Bucket="my-bucket", Prefix="logs/", MaxKeys=10)
    call("s3 GetObject", s3, "get_object", Bucket="my-bucket", Key="dir/a b.txt")
    call("s3 GetPart", s3, "get_part", Bucket="my-bucket", Key="big.bin", UploadId="up1", PartNumber=2)
    call("s3 GetObject path style", s3path, "get_object", Bucket="my-bucket", Key="dir/a.txt",
         ExpectedBucketOwner="123456789012")
    call("s3 HeadObject", s3, "head_object", Bucket="my-bucket", Key="k")
    call("s3 PutObject", s3, "put_object", Bucket="my-bucket", Key="k", Body=b"data", IfNoneMatch="*",
         Metadata={"owner": "me"}, ContentType="text/plain")
    call("s3 CopyObject", s3, "copy_object", Bucket="my-bucket", Key="k2",
         CopySource={"Bucket": "src-bucket", "Key": "k1"})
    call("s3 CreateMultipartUpload", s3, "create_multipart_upload", Bucket="my-bucket", Key="big")
    call("s3 UploadPart", s3, "upload_part", Bucket="my-bucket", Key="big", PartNumber=1, UploadId="u1",
         Body=b"part")
    call("s3 UploadPartCopy", s3, "upload_part_copy", Bucket="my-bucket", Key="big", PartNumber=2,
         UploadId="u1", CopySource="src-bucket/k1")
    call("s3 CompleteMultipartUpload", s3, "complete_multipart_upload", Bucket="my-bucket", Key="big",
         UploadId="u1", MultipartUpload={"Parts": [{"ETag": '"e1"', "PartNumber": 1}]})
    call("s3 ListParts", s3, "list_parts", Bucket="my-bucket", Key="big", UploadId="u1")
    call("s3 AbortMultipartUpload", s3, "abort_multipart_upload", Bucket="my-bucket", Key="big", UploadId="u1")
    call("s3 DeleteObject", s3, "delete_object", Bucket="my-bucket", Key="k")
    call("s3 DeleteObjects", s3, "delete_objects", Bucket="my-bucket",
         Delete={"Objects": [{"Key": "a"}, {"Key": "b/c"}], "Quiet": True})
    call("s3 PutBucketPolicy", s3, "put_bucket_policy", Bucket="my-bucket", Policy=policy)
    call("s3 GetBucketPolicy", s3, "get_bucket_policy", Bucket="my-bucket")
    call("s3 GetBucketAcl", s3, "get_bucket_acl", Bucket="my-bucket")
    call("s3 GetObjectAcl", s3, "get_object_acl", Bucket="my-bucket", Key="k")
    call("s3 PutBucketLifecycleConfiguration", s3, "put_bucket_lifecycle_configuration", Bucket="my-bucket",
         LifecycleConfiguration={"Rules": [{"ID": "r", "Status": "Enabled", "Filter": {"Prefix": "tmp/"},
                                            "Expiration": {"Days": 1}}]})
    call("s3 GetBucketLifecycleConfiguration", s3, "get_bucket_lifecycle_configuration", Bucket="my-bucket")
    call("s3 PutBucketTagging", s3, "put_bucket_tagging", Bucket="my-bucket",
         Tagging={"TagSet": [{"Key": "a", "Value": "1"}, {"Key": "b", "Value": "2"}]})
    call("s3 GetBucketAnalyticsConfiguration", s3, "get_bucket_analytics_configuration", Bucket="my-bucket",
         Id="a1")
    call("s3 ListBucketAnalyticsConfigurations", s3, "list_bucket_analytics_configurations", Bucket="my-bucket")
    call("s3 PutBucketNotificationConfiguration", s3, "put_bucket_notification_configuration",
         Bucket="my-bucket", NotificationConfiguration={"QueueConfigurations": [{
             "QueueArn": "arn:aws:sqs:us-east-1:123456789012:q", "Events": ["s3:ObjectCreated:*"]}]})
    call("s3 HeadBucket", s3, "head_bucket", Bucket="my-bucket")
    call("s3 ListObjects", s3, "list_objects", Bucket="my-bucket", Delimiter="/")
    call("s3 GetObject with versionId and range", s3, "get_object", Bucket="my-bucket", Key="k", VersionId="v1",
         Range="bytes=0-9")
    call("s3 GetObjectAttributes", s3, "get_object_attributes", Bucket="my-bucket", Key="k",
         ObjectAttributes=["ETag", "ObjectSize"])
    call("s3 PutObject gzip", s3, "put_object", Bucket="my-bucket", Key="k.gz", Body=b"x", ContentEncoding="gzip")
    call("s3 CreateBucket", s3, "create_bucket", Bucket="my-bucket",
         CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    call("s3 PutBucketAcl", s3, "put_bucket_acl", Bucket="my-bucket", AccessControlPolicy={
        "Owner": {"ID": "o1"},
        "Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "u1"}, "Permission": "READ"},
                   {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                    "Permission": "READ"}]})
    call("s3 PutBucketReplication", s3, "put_bucket_replication", Bucket="my-bucket", ReplicationConfiguration={
        "Role": "arn:aws:iam::123456789012:role/rep",
        "Rules": [{"Status": "Enabled", "Priority": 1, "Filter": {}, "DeleteMarkerReplication": {"Status": "Disabled"},
                   "Destination": {"Bucket": "arn:aws:s3:::other-bucket", "Account": "210987654321"}}]})
    call("s3 SelectObjectContent", s3, "select_object_content", Bucket="my-bucket", Key="data.csv",
         Expression="SELECT * FROM S3Object", ExpressionType="SQL",
         InputSerialization={"CSV": {}}, OutputSerialization={"JSON": {}})
    call("s3 RestoreObject", s3, "restore_object", Bucket="my-bucket", Key="k", RestoreRequest={"Days": 1})
    call("s3 ListObjectsV2 us-west-2", client("s3", region="us-west-2"), "list_objects_v2", Bucket="my-bucket")

    # The classifier's captures (5b step 4): one or more per action of the action table.
    other = "210987654321"
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                                "Principal": {"AWS": f"arn:aws:iam::{other}:root"}}]})
    public = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*",
                                                                 "Action": "secretsmanager:GetSecretValue",
                                                                 "Resource": "*"}]})
    call("iam DetachRolePolicy", iam, "detach_role_policy", RoleName="ci",
         PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess")
    call("iam CreateAccessKey", iam, "create_access_key", UserName="bob")
    call("iam DeleteAccessKey", iam, "delete_access_key", UserName="bob", AccessKeyId="AKIAIOSFODNN7EXAMPLE")
    call("iam CreateOpenIDConnectProvider", iam, "create_open_id_connect_provider",
         Url="https://token.actions.githubusercontent.com", ClientIDList=["sts.amazonaws.com"])
    call("iam DeleteSAMLProvider", iam, "delete_saml_provider",
         SAMLProviderArn="arn:aws:iam::123456789012:saml-provider/okta")
    call("iam UpdateAccountPasswordPolicy", iam, "update_account_password_policy", MinimumPasswordLength=14)
    call("iam AddRoleToInstanceProfile", iam, "add_role_to_instance_profile", InstanceProfileName="ip", RoleName="web")
    call("iam CreateRole trusted by another account", iam, "create_role", RoleName="x", Path="/team/",
         AssumeRolePolicyDocument=trust)
    call("iam AttachRolePolicy", iam, "attach_role_policy", RoleName="ci",
         PolicyArn="arn:aws:iam::123456789012:policy/team/p")

    call("sts GetSessionToken", sts, "get_session_token", DurationSeconds=900)
    call("sts GetScopedCredentials", sts, "get_scoped_credentials", DurationSeconds=900)

    call("secretsmanager GetSecretValue by ARN of another account", sm, "get_secret_value",
         SecretId=f"arn:aws:secretsmanager:us-west-2:{other}:secret:prod/db-AbCdEf")
    call("secretsmanager BatchGetSecretValue by id", sm, "batch_get_secret_value", SecretIdList=["dev/a", "dev/b"])
    call("secretsmanager PutResourcePolicy naming any principal", sm, "put_resource_policy", SecretId="prod/db",
         ResourcePolicy=public)
    call("secretsmanager CreateSecret as a cross-account replica", sm, "create_secret", Name="prod/db",
         CrossAccountPrimaryARN=f"arn:aws:secretsmanager:us-east-1:{other}:secret:prod/db-AbCdEf")
    call("secretsmanager AssociateCrossAccountReplica", sm, "associate_cross_account_replica", SecretId="prod/db",
         CrossAccountReplicaARN=f"arn:aws:secretsmanager:us-east-1:{other}:secret:prod/db-AbCdEf",
         ReplicationRoleARN="arn:aws:iam::123456789012:role/replicate")
    call("secretsmanager RotateSecret", sm, "rotate_secret", SecretId="prod/db",
         ExternalSecretRotationRoleArn="arn:aws:iam::123456789012:role/rotate",
         ExternalSecretRotationMetadata=[{"Key": "k", "Value": "v"}])
    call("secretsmanager CreateSecret with a KMS key of another account", sm, "create_secret", Name="prod/new",
         SecretString="s3cr3t-value", KmsKeyId=f"arn:aws:kms:us-east-1:{other}:key/1234abcd")

    call("ssm GetParameter /aws/reference/secretsmanager", ssm, "get_parameter",
         Name="/aws/reference/secretsmanager/prod/db", WithDecryption=True)
    call("ssm GetParametersByPath", ssm, "get_parameters_by_path", Path="/app", Recursive=True)
    call("ssm GetParametersByPath /aws/reference", ssm, "get_parameters_by_path",
         Path="/aws/reference/secretsmanager")
    call("ssm GetParameter by ARN of another account", ssm, "get_parameter",
         Name=f"arn:aws:ssm:us-east-1:{other}:parameter/app/db")
    call("ssm GetCommandInvocation", ssm, "get_command_invocation", CommandId="01234567-89ab-cdef-0123-456789abcdef", InstanceId="i-0abc")
    call("ssm GetMaintenanceWindowTask", ssm, "get_maintenance_window_task", WindowId="mw-0123456789abcdef0",
         WindowTaskId="01234567-89ab-cdef-0123-456789abcdef")
    call("ssm ModifyDocumentPermission public", ssm, "modify_document_permission", Name="doc",
         PermissionType="Share", AccountIdsToAdd=["All"])
    call("ssm UpdateDocument", ssm, "update_document", Name="doc", Content='{"schemaVersion": "2.2"}',
         DocumentVersion="$LATEST")
    call("ssm GetAccessToken", ssm, "get_access_token", AccessRequestId="oi-0123456789ab")
    call("ssm RegisterDefaultHostManagementConfiguration", ssm, "register_default_host_management_configuration",
         PermissionModel="CUSTOMER_MANAGED", RoleArn="arn:aws:iam::123456789012:role/dhmc")
    call("ssm StartSession", ssm, "start_session", Target="i-0abc", DocumentName="AWS-StartPortForwardingSession")
    call("ssm GetDeployablePatchSnapshotForInstance", ssm, "get_deployable_patch_snapshot_for_instance",
         InstanceId="i-0abc", SnapshotId="01234567-89ab-cdef-0123-456789abcdef")
    call("ssm SendCommand by tag", ssm, "send_command", DocumentName="AWS-RunShellScript",
         Targets=[{"Key": "tag:env", "Values": ["dev"]}], Parameters={"commands": ["cat /etc/passwd"]})
    call("ssm SendCommand to two instances", ssm, "send_command", DocumentName="AWS-RunShellScript",
         InstanceIds=["i-0abc", "i-0def"], Parameters={"commands": ["uptime"]})

    call("bedrock CreateProvisionedModelThroughput", bedrock, "create_provisioned_model_throughput", modelUnits=1,
         provisionedModelName="p", modelId="arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-v2")
    call("bedrock PutModelInvocationLoggingConfiguration", bedrock, "put_model_invocation_logging_configuration",
         loggingConfig={"cloudWatchConfig": {"logGroupName": "prompts", "roleArn": "arn:aws:iam::123456789012:role/log"},
                        "s3Config": {"bucketName": "prompt-logs"}, "textDataDeliveryEnabled": True})
    call("bedrock UpdateProject data retention", bedrock, "update_project", projectIdentifier="proj1",
         dataRetention={"mode": "provider_data_share"})
    call("bedrock PutAccountDataRetentionStorage", bedrock, "put_account_data_retention_storage",
         modelProvider="anthropic", storageDestination="customer_managed",
         storageConfiguration={"s3BucketArn": "arn:aws:s3:::retained", "s3BucketOwner": "123456789012", "kmsKeyArn": "arn:aws:kms:us-east-1:123456789012:key/k"})
    call("bedrock StartTrustedAccessProgramAccountApplication", bedrock,
         "start_trusted_access_program_account_application", programIdentifier="prog1")
    call("bedrock CreateGuardrail", bedrock, "create_guardrail", name="g", blockedInputMessaging="no",
         blockedOutputsMessaging="no", wordPolicyConfig={"wordsConfig": [{"text": "x"}]})

    call("bedrock-runtime StartAsyncInvoke", runtime, "start_async_invoke", modelId="amazon.nova-reel-v1:0",
         modelInput={"taskType": "TEXT_VIDEO"},
         outputDataConfig={"s3OutputDataConfig": {"s3Uri": "s3://out-bucket/runs/", "bucketOwner": "123456789012"}})
    call("bedrock-runtime InvokeModel naming an S3 object", runtime, "invoke_model", modelId="amazon.nova-pro-v1:0",
         body=b'{"messages": [{"content": [{"image": {"source": {"s3Location": {"uri": "s3://b/k.png"}}}}]}]}',
         contentType="application/json")
    call("bedrock-runtime CountTokens with an invokeModel body", runtime, "count_tokens", modelId="anthropic.claude-v2",
         input={"invokeModel": {"body": b'{"prompt": "read s3://b/k"}'}})

    call("s3 PutPublicAccessBlock", s3, "put_public_access_block", Bucket="my-bucket",
         PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                         "BlockPublicPolicy": False, "RestrictPublicBuckets": True})
    call("s3 PutObject public-read with owner and KMS key", s3, "put_object", Bucket="my-bucket", Key="pub/k",
         Body=b"x", ACL="public-read", ExpectedBucketOwner="123456789012", ServerSideEncryption="aws:kms",
         SSEKMSKeyId=f"arn:aws:kms:us-east-1:{other}:key/1234abcd")
    call("s3 CopyObject by version from another account", s3, "copy_object", Bucket="my-bucket", Key="dst",
         CopySource={"Bucket": "src-bucket", "Key": "a b/c.txt", "VersionId": "v1"}, ExpectedBucketOwner="123456789012",
         ExpectedSourceBucketOwner=other, IfNoneMatch="*")
    call("s3 GetObjectTorrent", s3, "get_object_torrent", Bucket="my-bucket", Key="k")
    call("s3 PutBucketInventoryConfiguration", s3, "put_bucket_inventory_configuration", Bucket="my-bucket", Id="i1",
         InventoryConfiguration={"Id": "i1", "IsEnabled": True, "IncludedObjectVersions": "All",
                                 "Schedule": {"Frequency": "Daily"},
                                 "Destination": {"S3BucketDestination": {"Bucket": "arn:aws:s3:::inv-bucket",
                                                                         "AccountId": other, "Format": "CSV"}}})
    call("s3 CreateSession", s3, "create_session", refused="no-s3-operation", Bucket="my-bucket")

    OUT.write_text(json.dumps({"description": "botocore requests captured by scripts/capture-aws-requests.py "
                                              "through a local before-send stub; never sent to AWS.",
                               "botocore": PIN, "requests": captured}, indent=2) + "\n")
    print(f"wrote {len(captured)} requests to {OUT}")


if __name__ == "__main__":
    main()
