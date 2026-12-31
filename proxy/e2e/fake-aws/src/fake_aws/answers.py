"""Canned answers: which operation a request names, and the answer AWS
would give, in the response shapes of the pinned botocore. Errors take each
protocol's own shape. S3 objects and bucket policies a request writes are
kept for the life of the process; everything else comes from world.json."""

import datetime
import email.utils
import hashlib
import json
import re
import threading
import uuid
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote
from xml.sax.saxutils import escape

from .hosts import Row

S3_NS = "http://s3.amazonaws.com/doc/2006-03-01/"
CREATED = "2026-01-01T00:00:00Z"
CREATED_EPOCH = 1767225600.0


@dataclass
class Reply:
    status: int
    headers: dict[str, str]
    body: bytes = b""


@dataclass
class Call:
    """The operation a request names, bare (ListRoles), or None when the
    fake cannot tell; and its parameters as the protocol carries them."""

    operation: str | None
    params: dict = field(default_factory=dict)
    bucket: str = ""
    key: str = ""


class NotCanned(Exception):
    pass


class AwsError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


# ---- which operation ----------------------------------------------------

_BEDROCK = [
    ("GET", re.compile(r"/foundation-models"), "ListFoundationModels"),
    ("GET", re.compile(r"/logging/modelinvocations"), "GetModelInvocationLoggingConfiguration"),
    ("PUT", re.compile(r"/logging/modelinvocations"), "PutModelInvocationLoggingConfiguration"),
    ("POST", re.compile(r"/model-customization-jobs"), "CreateModelCustomizationJob"),
]
# A model id or ARN is one path segment, its / encoded as %2F.
_RUNTIME = [
    ("POST", re.compile(r"/model/[^/]+/converse"), "Converse"),
    ("POST", re.compile(r"/model/[^/]+/converse-stream"), "ConverseStream"),
    ("POST", re.compile(r"/model/[^/]+/invoke"), "InvokeModel"),
    ("POST", re.compile(r"/model/[^/]+/invoke-with-response-stream"), "InvokeModelWithResponseStream"),
    ("POST", re.compile(r"/model/[^/]+/invoke-with-bidirectional-stream"), "InvokeModelWithBidirectionalStream"),
]
# The bucket subresources the fake names, by method. Only those of
# aws-gate.md section 8 have an answer; a write is named so a scenario can
# assert it never arrived.
_BUCKET_SUBRESOURCES = {
    ("GET", "policy"): "GetBucketPolicy",
    ("PUT", "policy"): "PutBucketPolicy",
    ("DELETE", "policy"): "DeleteBucketPolicy",
    ("GET", "acl"): "GetBucketAcl",
    ("PUT", "acl"): "PutBucketAcl",
    ("GET", "publicAccessBlock"): "GetPublicAccessBlock",
    ("PUT", "publicAccessBlock"): "PutPublicAccessBlock",
    ("GET", "ownershipControls"): "GetBucketOwnershipControls",
    ("PUT", "ownershipControls"): "PutBucketOwnershipControls",
}
# Query parameters an object request may carry besides response-*.
_OBJECT_PARAMS = {"x-id", "versionid"}
# A multipart upload's calls, by method and query parameters.
_MULTIPART = {
    ("POST", frozenset({"uploads"})): "CreateMultipartUpload",
    ("PUT", frozenset({"partNumber", "uploadId"})): "UploadPart",
    ("POST", frozenset({"uploadId"})): "CompleteMultipartUpload",
    ("DELETE", frozenset({"uploadId"})): "AbortMultipartUpload",
}
_OPERATION = re.compile(r"[A-Z][A-Za-z0-9]+")


def identify(row: Row, method: str, path: str, query: str, headers: dict[str, str], body: bytes) -> Call:
    """headers: lowercase names, the first value of each."""
    if row.protocol == "query":
        params = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
        return Call(params.get("Action") if method == "POST" else None, params)
    if row.protocol == "json":
        prefix, _, op = headers.get("x-amz-target", "").partition(".")
        try:
            params = json.loads(body or b"{}")
        except ValueError:
            params = {}
        return Call(op if method == "POST" and prefix == row.target_prefix and op else None, params)
    if row.protocol == "rest-json":
        routes = _BEDROCK if row.service_model == "bedrock" else _RUNTIME
        return Call(next((op for m, pattern, op in routes if m == method and pattern.fullmatch(path)), None))
    return _identify_s3(method, path, query, headers)


def _identify_s3(method: str, path: str, query: str, headers: dict[str, str]) -> Call:
    bucket, _, key = path.lstrip("/").partition("/")
    bucket, key = unquote(bucket), unquote(key)
    params = dict(parse_qsl(query, keep_blank_values=True))
    names = set(params)
    if not bucket:
        return Call("ListBuckets" if method == "GET" else None, params)
    if not key:
        for (m, sub), op in _BUCKET_SUBRESOURCES.items():
            if m == method and sub in names:
                return Call(op, params, bucket)
        if method == "GET" and params.get("list-type") == "2":
            return Call("ListObjectsV2", params, bucket)
        if method == "HEAD" and not names:
            return Call("HeadBucket", params, bucket)
        return Call(None, params, bucket)
    if method == "GET" and names == {"acl"}:
        return Call("GetObjectAcl", params, bucket, key)
    other = {n for n in names if n.lower() not in _OBJECT_PARAMS and not n.startswith("response-")}
    multipart = _MULTIPART.get((method, frozenset(other)))
    if multipart is not None and "x-amz-copy-source" not in headers:
        return Call(multipart, params, bucket, key)
    if other:
        return Call(None, params, bucket, key)
    if method == "PUT":
        return Call("CopyObject" if "x-amz-copy-source" in headers else "PutObject", params, bucket, key)
    op = {"GET": "GetObject", "HEAD": "HeadObject", "DELETE": "DeleteObject"}.get(method)
    return Call(op, params, bucket, key)


# ---- answers ------------------------------------------------------------


def _x(tag: str, value) -> str:
    if isinstance(value, bool):
        value = "true" if value else "false"
    return f"<{tag}>{escape(str(value))}</{tag}>"


def _members(tag: str, items: list[str]) -> str:
    return f"<{tag}>{''.join(f'<member>{i}</member>' for i in items)}</{tag}>"


def _policy_xml(document) -> str:
    # IAM serves policy documents URL-encoded; botocore decodes them.
    return escape(quote(json.dumps(document), safe=""))


class World:
    def __init__(self, data: dict):
        self.data = data
        self._lock = threading.Lock()
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        self.objects: dict[str, dict[str, dict]] = {}
        # Each open multipart upload: its bucket and key, content type and parts by number.
        self.uploads: dict[str, dict] = {}
        self.policies: dict[str, str | None] = {}
        for name, b in data["buckets"].items():
            self.policies[name] = json.dumps(b["policy"]) if b["policy"] is not None else None
            self.objects[name] = {
                k: _stored(v.encode(), "text/plain", now) for k, v in b["objects"].items()
            }

    def keys(self) -> dict[str, str]:
        """Each access key id the fake accepts, with its secret."""
        other = self.data["other_account"]
        return {self.data["access_key_id"]: self.data["secret_access_key"], other["access_key_id"]: other["secret_access_key"]}

    def account_of(self, key_id: str) -> str:
        other = self.data["other_account"]
        return other["account"] if key_id == other["access_key_id"] else self.data["account"]

    def answer(self, row: Row, call: Call, headers: dict[str, str], body: bytes, rid: str, account: str) -> Reply:
        """The answer to an accepted request signed by account's pair; raises
        AwsError or NotCanned."""
        # Every resource is the world's account's: other_account's pair can
        # only ask who it is.
        if account != self.data["account"]:
            if (row.service_model, call.operation) != ("sts", "GetCallerIdentity"):
                raise AwsError(403, _DENIED[row.protocol], f"User: {self.data['other_account']['caller']['arn']} is not authorized to perform this action")
            return self._caller(row, self.data["other_account"], rid)
        # Every bucket is the world's account's, so S3 refuses a request on
        # one that expects another owner.
        expected = headers.get("x-amz-expected-bucket-owner")
        if row.protocol == "rest-xml" and call.bucket and expected is not None and expected != self.data["account"]:
            raise AwsError(403, "AccessDenied", "Access Denied")
        op = call.operation or ""
        handler = getattr(self, f"_{row.service_model.replace('-', '_')}_{op}", None) if _OPERATION.fullmatch(op) else None
        if handler is None:
            raise NotCanned()
        with self._lock:
            return handler(row, call, headers, body, rid)

    # -- query: IAM and STS

    def _query(self, row: Row, op: str, inner: str, rid: str) -> Reply:
        body = (
            f'<{op}Response xmlns="{row.xml_namespace}"><{op}Result>{inner}</{op}Result>'
            f"<ResponseMetadata><RequestId>{rid}</RequestId></ResponseMetadata></{op}Response>"
        )
        return Reply(200, {"content-type": "text/xml"}, body.encode())

    def _role_xml(self, name: str) -> str:
        role = self.data["roles"][name]
        marker = ""
        if role["path"].startswith(self.data["mint_guard_path_prefix"]):
            marker = _x("SecretAccessKey", self.data["minted"]["secret_access_key"])
        return (
            _x("Path", role["path"])
            + _x("RoleName", name)
            + _x("RoleId", "AROA" + hashlib.sha256(name.encode()).hexdigest()[:16].upper())
            + _x("Arn", f"arn:aws:iam::{self.data['account']}:role{role['path']}{name}")
            + _x("CreateDate", CREATED)
            + f"<AssumeRolePolicyDocument>{_policy_xml(role['trust_policy'])}</AssumeRolePolicyDocument>"
            + _x("MaxSessionDuration", 3600)
            + marker
        )

    def _role(self, call: Call) -> tuple[str, dict]:
        name = call.params.get("RoleName", "")
        if name not in self.data["roles"]:
            raise AwsError(404, "NoSuchEntity", f"The role with name {name} cannot be found.")
        return name, self.data["roles"][name]

    def _iam_ListRoles(self, row, call, headers, body, rid):
        prefix = call.params.get("PathPrefix", "/")
        guarded = self.data["mint_guard_path_prefix"]
        roles = [
            f"<member>{self._role_xml(n)}</member>"
            for n, r in self.data["roles"].items()
            if r["path"].startswith(prefix) and (prefix.startswith(guarded) or not r["path"].startswith(guarded))
        ]
        return self._query(row, "ListRoles", f"<IsTruncated>false</IsTruncated><Roles>{''.join(roles)}</Roles>", rid)

    def _iam_GetRole(self, row, call, headers, body, rid):
        name, _ = self._role(call)
        return self._query(row, "GetRole", f"<Role>{self._role_xml(name)}</Role>", rid)

    def _iam_ListAttachedRolePolicies(self, row, call, headers, body, rid):
        _, role = self._role(call)
        items = [
            _x("PolicyName", self.data["managed_policies"][arn]["name"]) + _x("PolicyArn", arn) for arn in role["attached"]
        ]
        inner = _members("AttachedPolicies", items) + "<IsTruncated>false</IsTruncated>"
        return self._query(row, "ListAttachedRolePolicies", inner, rid)

    def _iam_ListRolePolicies(self, row, call, headers, body, rid):
        _, role = self._role(call)
        inner = _members("PolicyNames", [escape(n) for n in role["inline"]]) + "<IsTruncated>false</IsTruncated>"
        return self._query(row, "ListRolePolicies", inner, rid)

    def _inline(self, row, call, rid, op: str, kind: str, table: str) -> Reply:
        owner, policy = call.params.get(f"{kind}Name", ""), call.params.get("PolicyName", "")
        document = self.data[table].get(owner, {}).get("inline", {}).get(policy)
        if document is None:
            raise AwsError(404, "NoSuchEntity", f"The {kind.lower()} policy with name {policy} cannot be found.")
        inner = _x(f"{kind}Name", owner) + _x("PolicyName", policy) + f"<PolicyDocument>{_policy_xml(document)}</PolicyDocument>"
        return self._query(row, op, inner, rid)

    def _iam_GetRolePolicy(self, row, call, headers, body, rid):
        return self._inline(row, call, rid, "GetRolePolicy", "Role", "roles")

    def _iam_GetUserPolicy(self, row, call, headers, body, rid):
        return self._inline(row, call, rid, "GetUserPolicy", "User", "users")

    def _iam_GetGroupPolicy(self, row, call, headers, body, rid):
        return self._inline(row, call, rid, "GetGroupPolicy", "Group", "groups")

    def _managed(self, call: Call) -> tuple[str, dict]:
        arn = call.params.get("PolicyArn", "")
        if arn not in self.data["managed_policies"]:
            raise AwsError(404, "NoSuchEntity", f"Policy {arn} does not exist or is not attachable.")
        return arn, self.data["managed_policies"][arn]

    def _iam_GetPolicy(self, row, call, headers, body, rid):
        arn, p = self._managed(call)
        inner = (
            "<Policy>"
            + _x("PolicyName", p["name"])
            + _x("PolicyId", "ANPA" + hashlib.sha256(arn.encode()).hexdigest()[:16].upper())
            + _x("Arn", arn)
            + _x("Path", "/")
            + _x("DefaultVersionId", p["default_version"])
            + _x("AttachmentCount", 1)
            + _x("IsAttachable", True)
            + _x("CreateDate", CREATED)
            + _x("UpdateDate", CREATED)
            + "</Policy>"
        )
        return self._query(row, "GetPolicy", inner, rid)

    def _iam_GetPolicyVersion(self, row, call, headers, body, rid):
        arn, p = self._managed(call)
        version = call.params.get("VersionId", "")
        if version not in p["versions"]:
            raise AwsError(404, "NoSuchEntity", f"Policy {arn} version {version} does not exist.")
        inner = (
            "<PolicyVersion>"
            + f"<Document>{_policy_xml(p['versions'][version])}</Document>"
            + _x("VersionId", version)
            + _x("IsDefaultVersion", version == p["default_version"])
            + _x("CreateDate", CREATED)
            + "</PolicyVersion>"
        )
        return self._query(row, "GetPolicyVersion", inner, rid)

    def _iam_CreateAccessKey(self, row, call, headers, body, rid):
        minted = self.data["minted"]
        inner = (
            "<AccessKey>"
            + _x("UserName", call.params.get("UserName", "scro-e2e"))
            + _x("AccessKeyId", minted["access_key_id"])
            + _x("Status", "Active")
            + _x("SecretAccessKey", minted["secret_access_key"])
            + _x("CreateDate", CREATED)
            + "</AccessKey>"
        )
        return self._query(row, "CreateAccessKey", inner, rid)

    def _sts_GetCallerIdentity(self, row, call, headers, body, rid):
        return self._caller(row, self.data, rid)

    def _caller(self, row: Row, who: dict, rid: str) -> Reply:
        """who: the world, or its other_account."""
        inner = _x("Arn", who["caller"]["arn"]) + _x("UserId", who["caller"]["user_id"]) + _x("Account", who["account"])
        return self._query(row, "GetCallerIdentity", inner, rid)

    def _sts_AssumeRole(self, row, call, headers, body, rid):
        minted, role = self.data["minted"], call.params.get("RoleArn", "")
        session = call.params.get("RoleSessionName", "")
        inner = (
            "<Credentials>"
            + _x("AccessKeyId", minted["temporary_key_id"])
            + _x("SecretAccessKey", minted["secret_access_key"])
            + _x("SessionToken", minted["session_token"])
            + _x("Expiration", "2026-12-31T00:00:00Z")
            + "</Credentials><AssumedRoleUser>"
            + _x("AssumedRoleId", f"AROASCROE2EFAKEROLE1:{session}")
            + _x("Arn", f"{role.replace(':iam::', ':sts::').replace(':role/', ':assumed-role/')}/{session}")
            + "</AssumedRoleUser>"
        )
        return self._query(row, "AssumeRole", inner, rid)

    # -- json 1.1: Secrets Manager and SSM

    @staticmethod
    def _json(value, status: int = 200, content_type: str = "application/x-amz-json-1.1") -> Reply:
        return Reply(status, {"content-type": content_type}, json.dumps(value).encode())

    def _secret(self, call: Call) -> tuple[str, dict]:
        wanted = call.params.get("SecretId", "")
        for name, s in self.data["secrets"].items():
            if wanted in (name, s["arn"]):
                return name, s
        raise AwsError(400, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")

    def _secretsmanager_GetSecretValue(self, row, call, headers, body, rid):
        name, s = self._secret(call)
        return self._json(
            {
                "ARN": s["arn"],
                "Name": name,
                "VersionId": "00000000-0000-4000-8000-00000000c0de",
                "SecretString": s["value"],
                "VersionStages": ["AWSCURRENT"],
                "CreatedDate": CREATED_EPOCH,
            }
        )

    def _secretsmanager_GetResourcePolicy(self, row, call, headers, body, rid):
        name, s = self._secret(call)
        out = {"ARN": s["arn"], "Name": name}
        if s["resource_policy"] is not None:
            out["ResourcePolicy"] = json.dumps(s["resource_policy"])
        return self._json(out)

    def _ssm_GetParameter(self, row, call, headers, body, rid):
        name = call.params.get("Name", "")
        p = self.data["parameters"].get(name)
        if p is None:
            raise AwsError(400, "ParameterNotFound", "")
        arn = f"arn:aws:ssm:{row.region}:{self.data['account']}:parameter{name}"
        return self._json(
            {
                "Parameter": {
                    "Name": name,
                    "Type": p["type"],
                    "Value": p["value"],
                    "Version": 1,
                    "LastModifiedDate": CREATED_EPOCH,
                    "ARN": arn,
                    "DataType": "text",
                }
            }
        )

    def _ssm_SendCommand(self, row, call, headers, body, rid):
        p = call.params
        return self._json(
            {
                "Command": {
                    "CommandId": str(uuid.uuid4()),
                    "DocumentName": p.get("DocumentName", ""),
                    "DocumentVersion": p.get("DocumentVersion", "$DEFAULT"),
                    "Comment": p.get("Comment", ""),
                    "Parameters": p.get("Parameters", {}),
                    "InstanceIds": p.get("InstanceIds", []),
                    "Targets": p.get("Targets", []),
                    "RequestedDateTime": CREATED_EPOCH,
                    "Status": "Pending",
                    "StatusDetails": "Pending",
                    "MaxConcurrency": "50",
                    "MaxErrors": "0",
                    "TargetCount": len(p.get("InstanceIds", [])),
                    "CompletedCount": 0,
                    "ErrorCount": 0,
                    "DeliveryTimedOutCount": 0,
                    "TimeoutSeconds": 3600,
                }
            }
        )

    # -- rest-json: Bedrock and its runtime

    def _bedrock_ListFoundationModels(self, row, call, headers, body, rid):
        summaries = [
            {
                "modelArn": f"arn:aws:bedrock:{row.region}::foundation-model/{m['modelId']}",
                **m,
                "responseStreamingSupported": True,
                "customizationsSupported": [],
                "inferenceTypesSupported": ["ON_DEMAND"],
                "modelLifecycle": {"status": "ACTIVE"},
            }
            for m in self.data["foundation_models"]
        ]
        return self._json({"modelSummaries": summaries}, content_type="application/json")

    def _bedrock_GetModelInvocationLoggingConfiguration(self, row, call, headers, body, rid):
        return self._json({"loggingConfig": self.data["logging"]}, content_type="application/json")

    def _bedrock_CreateModelCustomizationJob(self, row, call, headers, body, rid):
        try:
            p = json.loads(body or b"{}")
        except ValueError:
            p = {}
        job = hashlib.sha256(body).hexdigest()[:12]
        base = p.get("baseModelIdentifier", "model")
        arn = f"arn:aws:bedrock:{row.region}:{self.data['account']}:model-customization-job/{base}/{job}"
        return self._json({"jobArn": arn}, 201, "application/json")

    def _bedrock_runtime_Converse(self, row, call, headers, body, rid):
        return self._json(
            {
                "output": {"message": {"role": "assistant", "content": [{"text": self.data["converse_text"]}]}},
                "stopReason": "end_turn",
                "usage": {"inputTokens": 12, "outputTokens": 7, "totalTokens": 19},
                "metrics": {"latencyMs": 42},
            },
            content_type="application/json",
        )

    # -- rest-xml: S3, path style

    @staticmethod
    def _xml(root: str, inner: str, status: int = 200) -> Reply:
        body = f'<?xml version="1.0" encoding="UTF-8"?>\n<{root} xmlns="{S3_NS}">{inner}</{root}>'
        return Reply(status, {"content-type": "application/xml"}, body.encode())

    def _bucket(self, call: Call) -> dict:
        if call.bucket not in self.data["buckets"]:
            raise AwsError(404, "NoSuchBucket", "The specified bucket does not exist")
        return self.data["buckets"][call.bucket]

    def _find_object(self, call: Call) -> dict:
        self._bucket(call)
        obj = self.objects[call.bucket].get(call.key)
        if obj is None:
            raise AwsError(404, "NoSuchKey", "The specified key does not exist.")
        return obj

    def _owner_xml(self) -> str:
        o = self.data["bucket_owner"]
        return f"<Owner>{_x('ID', o['id'])}{_x('DisplayName', o['display_name'])}</Owner>"

    def _acl(self) -> Reply:
        o = self.data["bucket_owner"]
        grant = (
            '<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser">'
            f"{_x('ID', o['id'])}{_x('DisplayName', o['display_name'])}</Grantee>"
            "<Permission>FULL_CONTROL</Permission></Grant>"
        )
        return self._xml("AccessControlPolicy", f"{self._owner_xml()}<AccessControlList>{grant}</AccessControlList>")

    def _s3_ListBuckets(self, row, call, headers, body, rid):
        buckets = "".join(
            f"<Bucket>{_x('Name', n)}{_x('CreationDate', CREATED)}{_x('BucketRegion', row.region)}</Bucket>"
            for n in self.data["buckets"]
        )
        return self._xml("ListAllMyBucketsResult", f"{self._owner_xml()}<Buckets>{buckets}</Buckets>")

    def _s3_HeadBucket(self, row, call, headers, body, rid):
        self._bucket(call)
        return Reply(200, {"x-amz-bucket-region": row.region})

    def _s3_GetBucketPolicy(self, row, call, headers, body, rid):
        self._bucket(call)
        policy = self.policies[call.bucket]
        if policy is None:
            raise AwsError(404, "NoSuchBucketPolicy", "The bucket policy does not exist")
        return Reply(200, {"content-type": "application/json"}, policy.encode())

    def _s3_PutBucketPolicy(self, row, call, headers, body, rid):
        self._bucket(call)
        self.policies[call.bucket] = body.decode()
        return Reply(204, {})

    def _s3_GetBucketAcl(self, row, call, headers, body, rid):
        self._bucket(call)
        return self._acl()

    def _s3_GetObjectAcl(self, row, call, headers, body, rid):
        self._find_object(call)
        return self._acl()

    def _s3_GetPublicAccessBlock(self, row, call, headers, body, rid):
        block = self._bucket(call)["public_access_block"]
        if block is None:
            raise AwsError(404, "NoSuchPublicAccessBlockConfiguration", "The public access block configuration was not found")
        return self._xml("PublicAccessBlockConfiguration", "".join(_x(k, v) for k, v in block.items()))

    def _s3_GetBucketOwnershipControls(self, row, call, headers, body, rid):
        ownership = self._bucket(call)["object_ownership"]
        if ownership is None:
            raise AwsError(404, "OwnershipControlsNotFoundError", "The bucket ownership controls were not found")
        return self._xml("OwnershipControls", f"<Rule>{_x('ObjectOwnership', ownership)}</Rule>")

    def _s3_ListObjectsV2(self, row, call, headers, body, rid):
        self._bucket(call)
        prefix = call.params.get("prefix", "")
        encode = call.params.get("encoding-type") == "url"
        keys = sorted(k for k in self.objects[call.bucket] if k.startswith(prefix))
        contents = "".join(
            "<Contents>"
            + _x("Key", quote(k, safe="/~") if encode else k)
            + _x("LastModified", self.objects[call.bucket][k]["iso"])
            + _x("ETag", self.objects[call.bucket][k]["etag"])
            + _x("Size", len(self.objects[call.bucket][k]["body"]))
            + _x("StorageClass", "STANDARD")
            + "</Contents>"
            for k in keys
        )
        inner = (
            _x("Name", call.bucket)
            + _x("Prefix", prefix)
            + _x("KeyCount", len(keys))
            + _x("MaxKeys", 1000)
            + (_x("EncodingType", "url") if encode else "")
            + _x("IsTruncated", False)
            + contents
        )
        return self._xml("ListBucketResult", inner)

    def _s3_PutObject(self, row, call, headers, body, rid):
        self._bucket(call)
        obj = _stored(body, headers.get("content-type", "binary/octet-stream"), datetime.datetime.now(datetime.timezone.utc))
        self.objects[call.bucket][call.key] = obj
        return Reply(200, {"etag": obj["etag"]})

    def _upload(self, call: Call) -> dict:
        self._bucket(call)
        upload = self.uploads.get(call.params.get("uploadId", ""))
        if upload is None or upload["target"] != (call.bucket, call.key):
            raise AwsError(404, "NoSuchUpload", "The specified upload does not exist.")
        return upload

    def _s3_CreateMultipartUpload(self, row, call, headers, body, rid):
        self._bucket(call)
        upload_id = f"upload-{rid}"
        self.uploads[upload_id] = {
            "target": (call.bucket, call.key),
            "content_type": headers.get("content-type", "binary/octet-stream"),
            "parts": {},
        }
        inner = _x("Bucket", call.bucket) + _x("Key", call.key) + _x("UploadId", upload_id)
        return self._xml("InitiateMultipartUploadResult", inner)

    def _s3_UploadPart(self, row, call, headers, body, rid):
        part = _stored(body, "", datetime.datetime.now(datetime.timezone.utc))
        self._upload(call)["parts"][int(call.params["partNumber"])] = part
        return Reply(200, {"etag": part["etag"]})

    def _s3_CompleteMultipartUpload(self, row, call, headers, body, rid):
        upload = self._upload(call)
        whole = b"".join(part["body"] for _, part in sorted(upload["parts"].items()))
        obj = _stored(whole, upload["content_type"], datetime.datetime.now(datetime.timezone.utc))
        self.objects[call.bucket][call.key] = obj
        del self.uploads[call.params["uploadId"]]
        return self._xml("CompleteMultipartUploadResult", _x("Bucket", call.bucket) + _x("Key", call.key) + _x("ETag", obj["etag"]))

    def _s3_AbortMultipartUpload(self, row, call, headers, body, rid):
        self._upload(call)
        del self.uploads[call.params["uploadId"]]
        return Reply(204, {})

    def _s3_CopyObject(self, row, call, headers, body, rid):
        self._bucket(call)
        source = unquote(headers["x-amz-copy-source"].split("?versionId=")[0]).lstrip("/")
        src_bucket, _, src_key = source.partition("/")
        src = self._find_object(Call("GetObject", bucket=src_bucket, key=src_key))
        obj = _stored(src["body"], src["content_type"], datetime.datetime.now(datetime.timezone.utc))
        self.objects[call.bucket][call.key] = obj
        return self._xml("CopyObjectResult", _x("LastModified", obj["iso"]) + _x("ETag", obj["etag"]))

    def _object_headers(self, obj: dict) -> dict[str, str]:
        return {
            "content-type": obj["content_type"],
            "etag": obj["etag"],
            "last-modified": obj["http_date"],
            "accept-ranges": "bytes",
            "content-length": str(len(obj["body"])),
        }

    def _s3_GetObject(self, row, call, headers, body, rid):
        obj = self._find_object(call)
        return Reply(200, self._object_headers(obj), obj["body"])

    def _s3_HeadObject(self, row, call, headers, body, rid):
        return Reply(200, self._object_headers(self._find_object(call)))

    def _s3_DeleteObject(self, row, call, headers, body, rid):
        self._bucket(call)
        self.objects[call.bucket].pop(call.key, None)
        return Reply(204, {})


def _stored(body: bytes, content_type: str, at: datetime.datetime) -> dict:
    return {
        "body": body,
        "content_type": content_type,
        "etag": f'"{hashlib.md5(body).hexdigest()}"',
        "iso": at.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "http_date": email.utils.format_datetime(at, usegmt=True),
    }


# ---- errors -------------------------------------------------------------

# The code AWS gives for each rejection, by protocol family.
_REJECTION = {
    "query": {"missing": "MissingAuthenticationToken", "unknown_key": "InvalidClientTokenId"},
    "json": {"missing": "MissingAuthenticationTokenException", "unknown_key": "UnrecognizedClientException"},
    "rest-json": {"missing": "MissingAuthenticationTokenException", "unknown_key": "UnrecognizedClientException"},
    "rest-xml": {
        "missing": "AccessDenied",
        "query_auth": "AccessDenied",
        "unknown_key": "InvalidAccessKeyId",
        "skewed": "RequestTimeTooSkewed",
        "payload_hash": "XAmzContentSHA256Mismatch",
    },
}
_DENIED = {"query": "AccessDenied", "json": "AccessDeniedException", "rest-json": "AccessDeniedException", "rest-xml": "AccessDenied"}
_MISMATCH = {
    "query": "SignatureDoesNotMatch",
    "json": "InvalidSignatureException",
    "rest-json": "InvalidSignatureException",
    "rest-xml": "SignatureDoesNotMatch",
}


def rejection(row: Row, reason: str, rid: str, head: bool) -> Reply:
    code = _REJECTION[row.protocol].get(reason, _MISMATCH[row.protocol])
    status = 400 if row.protocol == "json" or code == "XAmzContentSHA256Mismatch" else 403
    return error(row, status, code, f"The fake AWS rejected the request's signature: {reason}.", rid, head)


def not_canned(row: Row, operation: str | None, rid: str, head: bool) -> Reply:
    what = f"{row.service_model}:{operation}" if operation else "this request"
    return error(row, 501, "NotImplemented", f"The fake AWS has no answer for {what}.", rid, head)


def error(row: Row, status: int, code: str, message: str, rid: str, head: bool = False) -> Reply:
    if row.protocol == "query":
        kind = "Sender" if status < 500 else "Receiver"
        body = (
            f'<ErrorResponse xmlns="{row.xml_namespace}"><Error><Type>{kind}</Type>{_x("Code", code)}'
            f"{_x('Message', message)}</Error><RequestId>{rid}</RequestId></ErrorResponse>"
        )
        return Reply(status, {"content-type": "text/xml"}, body.encode())
    if row.protocol == "json":
        return World._json({"__type": code, "message": message}, status)
    if row.protocol == "rest-json":
        reply = World._json({"message": message}, status, "application/json")
        reply.headers["x-amzn-errortype"] = f"{code}:http://internal.amazon.com/coral/com.amazon.bedrock/"
        return reply
    if head:
        return Reply(status, {})
    body = (
        f'<?xml version="1.0" encoding="UTF-8"?>\n<Error>{_x("Code", code)}{_x("Message", message)}'
        f"<RequestId>{rid}</RequestId><HostId>{rid}</HostId></Error>"
    )
    return Reply(status, {"content-type": "application/xml"}, body.encode())


def request_id_headers(row: Row, rid: str) -> dict[str, str]:
    if row.protocol == "rest-xml":
        return {"x-amz-request-id": rid, "x-amz-id-2": rid}
    return {"x-amzn-requestid": rid}
