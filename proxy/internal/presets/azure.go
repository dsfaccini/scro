package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// azureVault is the host of each Key Vault the person names.
const azureVault = "{" + VaultParam + "}.vault.azure.net"

// Azure returns the preset azure: Resource Manager and the Key Vaults the
// person names, every call classified by the gate azure, plus Entra's token
// host, which the proxy process answers itself. The secret is an Azure root, a
// service principal's client secret or certificate; the proxy process
// exchanges it for access tokens and never lets one reach the agent machine.
// Each call returns fresh slices.
func Azure() Preset {
	inject := func(host string) store.Injection {
		return store.Injection{Host: host, Scheme: store.SchemeAzureOAuth}
	}
	return Preset{
		Name:  "azure",
		Title: "Azure",
		Allow: []allowlist.Rule{
			rule(azure.ARMHost, anyMethod, "/**"),
			rule(azureVault, anyMethod, "/**"),
			// `az` and the Azure SDKs send the placeholder here for a token.
			rule(azure.TokenHost, post, "/*/oauth2/v2.0/token"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{inject(azure.ARMHost), inject(azureVault), inject(azure.TokenHost)},
		Env:    []string{"AZURE_CLIENT_SECRET"},
		Gate:   azure.Gate,
		Setup: []string{
			"export AZURE_TENANT_ID={" + tenantParam + "}",
			"export AZURE_CLIENT_ID={" + clientParam + "}",
			// Without it, `az storage blob` asks Resource Manager for the
			// account's key, and hides the refusal behind an anonymous retry.
			"export AZURE_STORAGE_AUTH_MODE=login",
		},
		SecretPage: "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
		HostParams: map[string]string{VaultParam: azure.VaultPattern},
	}
}
