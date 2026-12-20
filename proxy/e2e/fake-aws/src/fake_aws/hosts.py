"""The hosts the fake AWS serves: the rows of the sigv4 host table
(proxy/docs/design/aws-proxy.md section 3) in us-east-1, the region of
world.json, plus the global IAM, STS and S3 hosts. S3 is served path style
only, as scro setup aws configures clients (aws-proxy.md section 6)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Row:
    service_model: str
    signing_name: str
    region: str
    protocol: str  # query, json, rest-json or rest-xml
    # query: the API version and XML namespace; json: the X-Amz-Target prefix.
    api_version: str = ""
    xml_namespace: str = ""
    target_prefix: str = ""


_IAM = Row("iam", "iam", "us-east-1", "query", "2010-05-08", "https://iam.amazonaws.com/doc/2010-05-08/")
_STS = Row("sts", "sts", "us-east-1", "query", "2011-06-15", "https://sts.amazonaws.com/doc/2011-06-15/")
_S3 = Row("s3", "s3", "us-east-1", "rest-xml")

HOSTS: dict[str, Row] = {
    "bedrock-runtime.us-east-1.amazonaws.com": Row("bedrock-runtime", "bedrock", "us-east-1", "rest-json"),
    "bedrock.us-east-1.amazonaws.com": Row("bedrock", "bedrock", "us-east-1", "rest-json"),
    "iam.amazonaws.com": _IAM,
    "sts.amazonaws.com": _STS,
    "sts.us-east-1.amazonaws.com": _STS,
    "secretsmanager.us-east-1.amazonaws.com": Row(
        "secretsmanager", "secretsmanager", "us-east-1", "json", target_prefix="secretsmanager"
    ),
    "ssm.us-east-1.amazonaws.com": Row("ssm", "ssm", "us-east-1", "json", target_prefix="AmazonSSM"),
    "s3.amazonaws.com": _S3,
    "s3.us-east-1.amazonaws.com": _S3,
}


def row_for(host_header: str) -> tuple[str, Row] | None:
    """The canonical host and its row for a Host header, which may carry :443."""
    host = host_header.strip().lower()
    if host.endswith(":443"):
        host = host[:-4]
    row = HOSTS.get(host)
    return (host, row) if row else None
