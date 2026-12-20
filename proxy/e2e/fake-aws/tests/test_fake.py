"""The fake AWS's self-test, straight to the fake with no proxy: boto3 and
the AWS CLI's botocore parse every canned answer, each accepted call leaves
one verified record, and a request botocore did not sign as it arrived is
rejected with AWS's error and recorded. Run it from this folder:

    uv run --locked python -m unittest discover -s tests -v
"""

import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parents[2] / "docs" / "testdata" / "sigv4.json"
RECORD_KEYS = {"host", "method", "path", "operation", "verified", "reason", "account", "status"}

sys.path.insert(0, str(HERE))
import clients  # noqa: E402
import direct  # noqa: E402


class Fake:
    """A fake AWS process in its own scratch directory."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="fake-aws-")
        self.dir = Path(self._tmp.name)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "fake_aws", "--dir", str(self.dir)], stdout=subprocess.PIPE, text=True
        )
        self.ready = json.loads(self.proc.stdout.readline())
        self.world = json.loads(Path(self.ready["world"]).read_text())
        self.requests = Path(self.ready["requests"])

    def records(self) -> list[dict]:
        return [json.loads(line) for line in self.requests.read_text().splitlines()]

    def stop(self) -> int:
        self.proc.terminate()
        code = self.proc.wait(10)
        self.proc.stdout.close()
        self._tmp.cleanup()
        return code


class FakeAWSTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake = Fake()
        cls.env = clients.client_env(cls.fake.ready, cls.fake.world, cls.fake.dir)
        cls._env = mock.patch.dict(os.environ, cls.env)
        cls._env.start()
        direct.route_to(cls.fake.ready)

    @classmethod
    def tearDownClass(cls):
        cls._env.stop()
        cls.fake.stop()

    def client(self, service: str, **kwargs):
        import boto3

        return boto3.client(service, **kwargs)

    def last_record(self) -> dict:
        return self.fake.records()[-1]

    def assertResults(self, results: list[dict]) -> None:
        for r in results:
            with self.subTest(r["name"]):
                self.assertTrue(r["ok"], r["detail"])
                self.assertTrue(r["records"], "the fake recorded no request")
                for record in r["records"]:
                    self.assertEqual(set(record), RECORD_KEYS)
                    self.assertTrue(record["verified"], record)
                    self.assertEqual(record["account"], self.fake.world["account"], record)
                if "operation" in r:
                    self.assertEqual(len(r["records"]), 1)
                    self.assertEqual(r["records"][0]["operation"], r["operation"])

    def test_ready(self):
        ready = self.fake.ready
        self.assertTrue(Path(ready["ca_pem"]).is_file())
        self.assertEqual(json.loads((self.fake.dir / "ready.json").read_text()), ready)
        self.assertEqual(ready["test_upstream"], ",".join(f"{h}={ready['address']}" for h in ready["hosts"]))
        self.assertIn("iam.amazonaws.com", ready["hosts"])
        self.assertIn("s3.us-east-1.amazonaws.com", ready["hosts"])

    def run_clients(self, client: str) -> dict:
        fake = Fake()
        try:
            out = subprocess.run(
                [sys.executable, str(HERE / "clients.py"), str(fake.dir / "ready.json"), client],
                capture_output=True, text=True, timeout=300,
            )  # fmt: skip
        finally:
            self.assertEqual(fake.stop(), 0, "the fake did not exit 0 on SIGTERM")
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_boto3_parses_every_answer(self):
        report = self.run_clients("boto3")
        self.assertEqual(report["botocore"], "1.43.123")
        self.assertResults(report["results"])

    def test_awscli_parses_every_answer(self):
        report = self.run_clients("awscli")
        self.assertEqual(report["botocore"], "1.43.62")
        self.assertResults(report["results"])

    def test_profile_arn_path(self):
        self.client("bedrock-runtime").converse(
            modelId=self.fake.world["inference_profile_arn"], messages=[{"role": "user", "content": [{"text": "Hi"}]}]
        )
        self.assertEqual(
            self.last_record()["path"],
            "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aapplication-inference-profile%2Fscro-e2e-profile/converse",
        )

    # ---- rejections

    def assertRejected(self, call, code: str, reason: str) -> None:
        from botocore.exceptions import ClientError

        with self.assertRaises(ClientError) as caught:
            call()
        self.assertEqual(caught.exception.response["Error"]["Code"], code)
        record = self.last_record()
        self.assertEqual((record["verified"], record["reason"]), (False, reason), record)

    def tampered(self, service: str, edit):
        client = self.client(service)

        def before_send(request, **_):
            edit(request)

        client.meta.events.register("before-send", before_send)
        return client

    @staticmethod
    def flip_signature(request):
        auth = request.headers["Authorization"]
        auth = auth.decode() if isinstance(auth, bytes) else auth
        request.headers["Authorization"] = auth[:-1] + ("0" if auth[-1] != "0" else "1")

    def test_tampered_signature(self):
        cases = [
            ("iam", lambda c: c.list_roles(), "SignatureDoesNotMatch"),
            ("sts", lambda c: c.get_caller_identity(), "SignatureDoesNotMatch"),
            ("secretsmanager", lambda c: c.get_secret_value(SecretId="scro-e2e-secret"), "InvalidSignatureException"),
            ("ssm", lambda c: c.get_parameter(Name="/scro-e2e/db-password"), "InvalidSignatureException"),
            ("bedrock", lambda c: c.list_foundation_models(), "InvalidSignatureException"),
            ("s3", lambda c: c.list_buckets(), "SignatureDoesNotMatch"),
        ]
        for service, call, code in cases:
            with self.subTest(service):
                client = self.tampered(service, self.flip_signature)
                self.assertRejected(lambda: call(client), code, "signature")

    def test_wrong_secret(self):
        client = self.client(
            "iam", aws_access_key_id=self.env["AWS_ACCESS_KEY_ID"], aws_secret_access_key="scro/E2E+notTheFakeSecretKey/0000000000"
        )
        self.assertRejected(client.list_roles, "SignatureDoesNotMatch", "signature")

    def test_unknown_key(self):
        client = self.client("s3", aws_access_key_id="AKIASCROE2EOTHERKEY1", aws_secret_access_key=self.env["AWS_SECRET_ACCESS_KEY"])
        self.assertRejected(client.list_buckets, "InvalidAccessKeyId", "unknown_key")

    def test_other_account(self):
        from botocore.exceptions import ClientError

        other = self.fake.world["other_account"]
        keys = {"aws_access_key_id": other["access_key_id"], "aws_secret_access_key": other["secret_access_key"]}
        who = self.client("sts", **keys).get_caller_identity()
        self.assertEqual((who["Account"], who["Arn"], who["UserId"]), (other["account"], other["caller"]["arn"], other["caller"]["user_id"]))
        record = self.last_record()
        self.assertEqual((record["verified"], record["account"]), (True, other["account"]))
        cases = [
            ("iam", lambda c: c.list_roles(), "AccessDenied"),
            ("secretsmanager", lambda c: c.get_secret_value(SecretId="scro-e2e-secret"), "AccessDeniedException"),
            ("bedrock", lambda c: c.list_foundation_models(), "AccessDeniedException"),
            ("s3", lambda c: c.list_buckets(), "AccessDenied"),
        ]
        for service, call, code in cases:
            with self.subTest(service):
                with self.assertRaises(ClientError) as caught:
                    call(self.client(service, **keys))
                self.assertEqual(caught.exception.response["Error"]["Code"], code)
                record = self.last_record()
                self.assertEqual((record["verified"], record["account"], record["status"]), (True, other["account"], 403))

    def test_missing_signature(self):
        import botocore
        from botocore.config import Config

        client = self.client("iam", config=Config(signature_version=botocore.UNSIGNED))
        self.assertRejected(client.list_roles, "MissingAuthenticationToken", "missing")

    def test_body_changed_after_signing(self):
        def edit(request):
            request.body = request.body.replace(b"scro-e2e-secret", b"scro-e2e-secreT")

        client = self.tampered("secretsmanager", edit)
        self.assertRejected(lambda: client.get_secret_value(SecretId="scro-e2e-secret"), "InvalidSignatureException", "signature")

    def test_s3_body_changed_after_signing(self):
        def edit(request):
            body = request.body.read() if hasattr(request.body, "read") else request.body
            request.body = b"X" + body[1:]

        client = self.tampered("s3", edit)
        put = lambda: client.put_object(Bucket="scro-e2e-bucket", Key="k.txt", Body=b"signed body")  # noqa: E731
        self.assertRejected(put, "XAmzContentSHA256Mismatch", "payload_hash")

    def test_unsigned_amz_header(self):
        def edit(request):
            request.headers["x-amz-meta-added"] = "after signing"

        client = self.tampered("s3", edit)
        put = lambda: client.put_object(Bucket="scro-e2e-bucket", Key="k.txt", Body=b"body")  # noqa: E731
        self.assertRejected(put, "SignatureDoesNotMatch", "unsigned_header")

    def test_expected_bucket_owner(self):
        from botocore.exceptions import ClientError

        s3, account, bucket = self.client("s3"), self.fake.world["account"], "scro-e2e-bucket"
        s3.get_bucket_policy(Bucket=bucket, ExpectedBucketOwner=account)
        self.assertEqual((self.last_record()["verified"], self.last_record()["status"]), (True, 200))
        other = "210987654321"
        calls = {
            "GetBucketPolicy": lambda: s3.get_bucket_policy(Bucket=bucket, ExpectedBucketOwner=other),
            "GetBucketAcl": lambda: s3.get_bucket_acl(Bucket=bucket, ExpectedBucketOwner=other),
            "GetObjectAcl": lambda: s3.get_object_acl(Bucket=bucket, Key="hello.txt", ExpectedBucketOwner=other),
            "GetPublicAccessBlock": lambda: s3.get_public_access_block(Bucket=bucket, ExpectedBucketOwner=other),
            "GetBucketOwnershipControls": lambda: s3.get_bucket_ownership_controls(Bucket=bucket, ExpectedBucketOwner=other),
        }
        for operation, call in calls.items():
            with self.subTest(operation):
                with self.assertRaises(ClientError) as caught:
                    call()
                self.assertEqual(caught.exception.response["Error"]["Code"], "AccessDenied")
                record = self.last_record()
                self.assertEqual((record["operation"], record["verified"], record["status"]), (f"s3:{operation}", True, 403))

        # The header counts only signed: one added after signing is rejected.
        def edit(request):
            request.headers["x-amz-expected-bucket-owner"] = account

        client = self.tampered("s3", edit)
        self.assertRejected(lambda: client.get_bucket_policy(Bucket=bucket), "SignatureDoesNotMatch", "unsigned_header")

    def test_skewed_date(self):
        import botocore.auth

        old = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - datetime.timedelta(minutes=20)
        client = self.client("s3")
        with mock.patch.object(botocore.auth, "get_current_datetime", lambda *_, **__: old):
            self.assertRejected(client.list_buckets, "RequestTimeTooSkewed", "skewed")

    def test_wrong_scope(self):
        client = self.client("secretsmanager", region_name="us-west-2", endpoint_url="https://secretsmanager.us-east-1.amazonaws.com")
        self.assertRejected(lambda: client.get_secret_value(SecretId="scro-e2e-secret"), "InvalidSignatureException", "scope")

    def test_presigned_url(self):
        import urllib3
        from botocore.config import Config

        pool = urllib3.PoolManager(ca_certs=self.env["AWS_CA_BUNDLE"])
        for version in ("s3", "s3v4"):  # SigV2 and SigV4 query signatures
            with self.subTest(version):
                client = self.client("s3", config=Config(signature_version=version))
                url = client.generate_presigned_url("get_object", Params={"Bucket": "scro-e2e-bucket", "Key": "hello.txt"})
                response = pool.request("GET", url)
                self.assertEqual(response.status, 403)
                self.assertIn(b"<Code>AccessDenied</Code>", response.data)
                self.assertEqual(self.last_record()["reason"], "query_auth")


class VectorsTest(unittest.TestCase):
    """The check accepts each request of proxy/docs/testdata/sigv4.json,
    which botocore signed, and rejects it with its signature changed."""

    def test_vectors(self):
        from fake_aws.verify import verify

        data = json.loads(VECTORS.read_text())
        at = datetime.datetime.strptime(data["time"], "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
        for v in data["vectors"]:
            host, _, rest = v["url"].removeprefix("https://").partition("/")
            headers = [*v["headers"].items(), ("host", host), ("x-amz-date", data["time"])]
            if "x_amz_content_sha256" in v:
                headers.append(("x-amz-content-sha256", v["x_amz_content_sha256"]))

            def check(authorization: str) -> str | None:
                return verify(
                    method=v["method"], host=host, target="/" + rest, headers=[*headers, ("authorization", authorization)],
                    body=v["body"].encode(), signing_name=v["signing_name"], region=v["region"],
                    s3=v["service_model"] == "s3", keys={data["access_key_id"]: data["secret_access_key"]}, now=at,
                )  # fmt: skip

            with self.subTest(v["name"]):
                self.assertIsNone(check(v["authorization"]))
                flipped = v["authorization"][:-1] + ("0" if v["authorization"][-1] != "0" else "1")
                self.assertEqual(check(flipped), "signature")


if __name__ == "__main__":
    unittest.main()
