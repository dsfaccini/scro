- C-staged-registry-credentials [registry] Report saved logins in scro doctor first. Then keep logins in the proxy process for pulls and policy-checked manifest publications and deletes, with a registry-scoped daemon machine token. Start with Cloudflare if both client flows pass verification, otherwise ECR — surface bypasses early and keep registry credentials off machines.

Stage 2 starts with Cloudflare if both the configured Docker engine and the
prebuilt-image workflows pass verification. Otherwise it starts with ECR.
The order of later providers remains open.

The [container registry design](../docs/design/container-registries.md)
specifies request and credential boundaries, including approvals for digest
publications and referrers. It records the checks still needed and the open
choices for import, Docker Desktop trust and other implementation details.
