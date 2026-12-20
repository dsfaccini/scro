# The Azure CLI through scro

Studied, not designed. Queued after `gcloud` (C309).

`az` cannot go through scro today, and storing an Azure access token does
not work around that.

## 1. Why a stored token fails

- An Entra access token lives a random 60 to 90 minutes. A configurable
  token lifetime policy sets it between 10 minutes and one day
  ([access tokens][entra-at], [configurable lifetimes][entra-ctl], sourced).
- A stored token then needs a new store, two passkey taps, every hour. That
  is why `credential.put` refuses temporary AWS keys
  (`proxy/docs/design/sigv4.md`, "Temporary credentials").

## 2. What real support needs

1. **The proxy process exchanges a root for tokens.** It holds a service
   principal's client secret or certificate and exchanges it at
   `login.microsoftonline.com` for access tokens, one per audience: Azure
   Resource Manager, Graph, Key Vault, Storage. No injection does this
   today: `bearer`, `header` and `basic` attach a stored secret, and `sigv4`
   signs with one. `sigv4.md` names the cost: a long-lived source credential
   plus a call to a route that mints credentials.
   - The access token stays in the proxy process, as for Google Cloud
     (C327): on the machine it would let the agent call Azure without scro
     for its lifetime. `google_oauth` (`docs/design/google-cloud.md` §2) is
     the shape to follow.
2. **A placeholder `az` accepts.** Either `az`'s own token cache or a managed
   identity endpoint the agent host serves. Azure Container Instances sets
   `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` and runs `az login --identity`
   ([ACI managed identity][aci-mi], sourced). That `az` reads those two
   variables outside Azure is unverified.
3. **An Azure gate.** Without one, Resource Manager writes such as role
   assignments pass on allow rules alone, with no tap.
   - Resource Manager names each operation in its REST path (inference:
     simpler to classify than AWS's protocols).
   - The mint guard's counterpart must withhold answers that carry keys.
     `Storage Accounts - List Keys` is a `POST …/listKeys` that returns the
     account keys ([List Keys][st-listkeys], sourced). The full list of such
     operations is not studied.

The AWS gate this parallels is about 15,000 lines of TypeScript and Go,
tests included and generated models excluded (`gate/packages/core/src/aws`,
`proxy/internal/sigv4`, counted 2026-11-27).

## 3. Azure that goes through scro today

- Azure OpenAI with its `api-key` header: a custom credential
  (`scro add-key custom`) with `header` injection
  ([Azure OpenAI reference][aoai], sourced).
- Azure DevOps personal access tokens: likely `basic`; unverified.
- Storage SAS tokens: no. They ride in the query string, and D53 removed the
  query scheme (`proxy/docs/design/credential-sets.md`).
- Storage shared key: no. It signs each request, a new scheme like `sigv4`
  (inference).

## 4. Order

Build the exchange of §2.1 once, for `gcloud`, which `proxy/PRODUCT.md`
already queues after AWS. Azure follows on it with its own placeholder and
gate.

[entra-at]: https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens
[entra-ctl]: https://learn.microsoft.com/en-us/entra/identity-platform/configurable-token-lifetimes
[aci-mi]: https://learn.microsoft.com/en-us/azure/container-instances/container-instances-managed-identity
[st-listkeys]: https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/list-keys
[aoai]: https://learn.microsoft.com/en-us/azure/foundry/openai/reference
