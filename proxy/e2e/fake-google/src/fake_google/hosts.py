"""The hosts the fake serves: a subset of the Google host table
(proxy/internal/gcp) and Google's token host."""

TOKEN = "oauth2.googleapis.com"
VERTEX_GLOBAL = "aiplatform.googleapis.com"
VERTEX_REGIONAL = "us-central1-aiplatform.googleapis.com"
VERTEX_US = "aiplatform.us.rep.googleapis.com"
STORAGE = "storage.googleapis.com"
IAM = "iam.googleapis.com"
CRM = "cloudresourcemanager.googleapis.com"

HOSTS = (TOKEN, VERTEX_GLOBAL, VERTEX_REGIONAL, VERTEX_US, STORAGE, IAM, CRM)
VERTEX = (VERTEX_GLOBAL, VERTEX_REGIONAL, VERTEX_US)


def host_of(header: str) -> str | None:
    name = header.lower().removesuffix(":443")
    return name if name in HOSTS else None
