"""The fake's signature check: botocore's own signer, never the proxy's.

verify() rebuilds the request from what arrived, keeps only the headers its
Authorization header names, signs it with botocore's SigV4Auth (S3SigV4Auth
for S3) at the request's own X-Amz-Date, and compares. As AWS does, it also
refuses an x-amz-* header left out of the signature, a payload hash that is
not the body's, and a date more than 15 minutes from now.
"""

import datetime
import hashlib
import hmac
import re
import threading
from collections.abc import Mapping
from unittest import mock

import botocore.auth
from botocore.auth import S3SigV4Auth, SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

# Each reason the fake records for a rejected request.
REASONS = (
    "missing",  # no Authorization header
    "query_auth",  # a presigned URL: a SigV4 or SigV2 signature in the query
    "malformed",  # an Authorization header botocore would not write, or a signed header absent
    "unknown_key",  # none of the fake's access key ids
    "scope",  # a credential scope of another date, region or service
    "date",  # no signed X-Amz-Date, or not a SigV4 timestamp
    "skewed",  # X-Amz-Date more than 15 minutes from now
    "unsigned_header",  # an x-amz-* header or Host left out of SignedHeaders
    "payload_hash",  # x-amz-content-sha256 absent on S3, or not the body's SHA-256
    "signed_headers",  # botocore signs another header list
    "signature",  # botocore computes another signature
)

_AUTH = re.compile(
    r"AWS4-HMAC-SHA256 Credential=(?P<key>[^/\s,]+)/(?P<date>\d{8})/(?P<region>[^/\s,]+)/(?P<service>[^/\s,]+)/aws4_request,"
    r"\s*SignedHeaders=(?P<signed>[a-z0-9_;-]+),\s*Signature=(?P<sig>[0-9a-f]{64})"
)
_TIMESTAMP = "%Y%m%dT%H%M%SZ"
_SKEW = datetime.timedelta(minutes=15)


def credential_key(authorization: str) -> str | None:
    """The access key id an Authorization header's credential names, or None."""
    m = _AUTH.fullmatch(authorization.strip())
    return m["key"] if m else None

# add_auth reads the clock through botocore.auth.get_current_datetime; the
# check swaps in the request's own time, one request at a time.
_clock = threading.Lock()


def verify(
    *,
    method: str,
    host: str,
    target: str,
    headers: list[tuple[str, str]],
    body: bytes,
    signing_name: str,
    region: str,
    s3: bool,
    keys: Mapping[str, str],
    now: datetime.datetime,
) -> str | None:
    """None when botocore signs this request as it arrived; else a REASONS entry.

    target is the request target as sent, path and query still encoded.
    headers are the received (name, value) pairs, repeats included. keys maps
    each access key id the fake accepts to its secret."""
    _, _, query = target.partition("?")
    query_keys = {pair.partition("=")[0].lower() for pair in query.split("&") if pair}
    if query_keys & {"x-amz-signature", "x-amz-credential", "signature", "awsaccesskeyid"}:
        return "query_auth"

    by_name: dict[str, list[str]] = {}
    for name, value in headers:
        by_name.setdefault(name.lower(), []).append(value)
    auths = by_name.get("authorization", [])
    if not auths:
        return "missing"
    m = _AUTH.fullmatch(auths[0].strip())
    if len(auths) != 1 or m is None:
        return "malformed"
    secret = keys.get(m["key"])
    if secret is None:
        return "unknown_key"
    signed = m["signed"].split(";")
    if any(name not in by_name for name in signed):
        return "malformed"

    dates = by_name.get("x-amz-date", [])
    if "x-amz-date" not in signed or len(dates) != 1:
        return "date"
    try:
        at = datetime.datetime.strptime(dates[0].strip(), _TIMESTAMP).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return "date"
    if (m["date"], m["region"], m["service"]) != (at.strftime("%Y%m%d"), region, signing_name):
        return "scope"
    if abs(now - at) > _SKEW:
        return "skewed"

    if "host" not in signed or any(n.startswith("x-amz-") and n not in signed for n in by_name):
        return "unsigned_header"
    body_hash = hashlib.sha256(body).hexdigest()
    content_hashes = by_name.get("x-amz-content-sha256", [])
    if (s3 and not content_hashes) or any(v.strip() != body_hash for v in content_hashes):
        return "payload_hash"

    request = AWSRequest(method=method, url=f"https://{host}{target}", data=body)
    for name in signed:
        for value in by_name[name]:
            request.headers[name] = value
    signer = (S3SigV4Auth if s3 else SigV4Auth)(Credentials(m["key"], secret), signing_name, region)
    with _clock, mock.patch.object(botocore.auth, "get_current_datetime", lambda *_, **__: at.replace(tzinfo=None)):
        signer.add_auth(request)
    want = _AUTH.fullmatch(request.headers["Authorization"])
    if want is None or want["signed"] != m["signed"]:
        return "signed_headers"
    if not hmac.compare_digest(want["sig"], m["sig"]):
        return "signature"
    return None
