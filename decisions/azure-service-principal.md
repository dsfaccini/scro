- C-azure-service-principal [credential] The vault holds a service principal's certificate or client secret, and the proxy process exchanges it for Azure access tokens; `az` and the SDKs hold a placeholder. No person's refresh token and no stored access token — the machine gets nothing that works without scro, and no tap is needed as tokens expire.

The token URL is built in code from the tenant GUID, so a stored root cannot name another host. A host's audience comes from a fixed table, and Microsoft Graph is not in it: an `azure` credential never gets a Graph token.
