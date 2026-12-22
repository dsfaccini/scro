# The Azure CLI through scro

**Status: v1 is built: Azure Resource Manager and Key Vault.** Blob Storage and
Microsoft Graph are not. Nothing has run against a real tenant yet: the tests
use fake Entra and Azure hosts.

## 1. How it works

- The vault holds an Azure root: a service principal's client secret or
  certificate. `scro key add azure FILE` stores it, and `--vault NAME` names
  each Key Vault the agents use. A stored access token would not do: it lives
  a random 60 to 90 minutes ([access tokens][entra-at], sourced).
- The machine holds `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and a placeholder in
  `AZURE_CLIENT_SECRET`. The proxy process answers the token request at
  `login.microsoftonline.com` with the placeholder, and attaches the real
  access token after the gate allows (C-azure-service-principal).
- `scro setup azure` logs `az` in with the placeholder. Azure's SDKs need no
  setup. Do not run `az login` yourself, and `az login --identity` does not
  work: `az` decodes that token to find the tenant.
- The `azure` gate reads each operation from the request path, and the
  resources inside an ARM template. A role assignment asks or is locked
  (C-azure-role-assignments).
- Give the service principal a narrow role, such as Contributor on one
  resource group.

## 2. What v1 leaves out

- Blob Storage, container registries, AKS API servers, SQL, Cosmos DB,
  Service Bus, Azure DevOps and sovereign clouds.
- Microsoft Graph, so `az ad` does not work, and `az role assignment create`
  needs `--assignee-object-id` with `--assignee-principal-type`.
- A template by link or a template spec, and `--rollback-on-error`, which scro
  cannot see. Deploy the file inline.
- A function app's host runtime (`…/hostruntime/…`), which hands out keys and
  files.
- A disk's SAS address: Azure answers the request for it with a poll, and the
  proxy process withholds the address the poll returns.

## 3. Azure that goes through scro today

- Azure OpenAI with its `api-key` header: a custom credential
  (`scro key add custom`) with `header` injection
  ([Azure OpenAI reference][aoai], sourced).
- Azure DevOps personal access tokens: likely `basic`; unverified.
- Storage SAS tokens: no. They ride in the query string, and D53 removed the
  query scheme (`proxy/docs/design/credential-sets.md`).
- Storage shared key: no. It signs each request, a new scheme like `sigv4`
  (inference).

[entra-at]: https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens
[aoai]: https://learn.microsoft.com/en-us/azure/foundry/openai/reference
