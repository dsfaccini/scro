package azure

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	// ARMHost is Azure Resource Manager, the control plane of every service.
	ARMHost = "management.azure.com"
	// TokenHost is Entra's login host. The proxy process answers its token
	// endpoint itself and forwards no grant.
	TokenHost = "login.microsoftonline.com"
	// vaultSuffix ends the host of every Key Vault in Azure's public cloud.
	vaultSuffix = ".vault.azure.net"
)

// Audience is what an access token is for. The audience table maps each host
// to one, so no request can name another, such as Microsoft Graph.
type Audience string

const (
	AudienceARM   Audience = "https://management.azure.com"
	AudienceVault Audience = "https://vault.azure.net"
)

// VaultPattern is {v}: a Key Vault name, 3 to 24 letters, digits and hyphens,
// as its host carries it.
const VaultPattern = `^[a-z][a-z0-9-]{1,22}[a-z0-9]$`

var vaultPattern = regexp.MustCompile(VaultPattern)

// IsVault reports whether name is a Key Vault name in lowercase.
func IsVault(name string) bool { return vaultPattern.MatchString(name) }

// Row is one row of the Azure host table: the audience a host takes and, for
// a Key Vault host, the vault's name.
type Row struct {
	Audience Audience `json:"audience"`
	Vault    string   `json:"vault,omitempty"`
}

// Lookup returns the row of the Azure host table for host, a lowercase host
// name with no port or with port 443. TokenHost is not a row: it takes no
// access token.
func Lookup(host string) (Row, bool) {
	name := strings.TrimSuffix(host, ":443")
	if name == ARMHost {
		return Row{Audience: AudienceARM}, true
	}
	if v, ok := strings.CutSuffix(name, vaultSuffix); ok && IsVault(v) {
		return Row{Audience: AudienceVault, Vault: v}, true
	}
	return Row{}, false
}

// IsToken reports whether host is TokenHost.
func IsToken(host string) bool {
	return strings.TrimSuffix(host, ":443") == TokenHost
}

// discoveryPattern is the OpenID configuration of a tenant, v2.0 or v1, and
// the instance discovery document, which clients read before they sign in.
var discoveryPattern = regexp.MustCompile(`^/(common/discovery/instance|[A-Za-z0-9.-]{1,253}/(v2\.0/)?\.well-known/openid-configuration)$`)

// IsDiscovery reports whether a request with method to u on TokenHost reads a
// public discovery document, which takes no credential.
func IsDiscovery(method string, u *url.URL) bool {
	return method == http.MethodGet && discoveryPattern.MatchString(u.EscapedPath())
}

// DefaultFetchPaths are the read-through GET path globs the gate azure may
// read when SCRO_PROXY_GATE_AZURE_FETCH_PATHS is not set. FetchAllowed bounds
// them whatever the configuration says.
var DefaultFetchPaths = []string{
	"/providers/Microsoft.Authorization/roleDefinitions/*",
	"/subscriptions/*",
	"/subscriptions/*/providers/Microsoft.Authorization/roleDefinitions/*",
	"/subscriptions/*/resourceGroups/**",
}

const (
	maxFetchPath = 2048
	apiVersion   = `[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?`
	guidAnyCase  = `[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`
	// segment is one path segment of a resource id, with no escape and no
	// segment of dots alone.
	segment = `[A-Za-z0-9_()-][A-Za-z0-9_.()-]*`
)

var (
	fetchPath = regexp.MustCompile(`(?i)^(/subscriptions/` + guidAnyCase +
		`(/resourceGroups/` + segment + `(/providers/` + segment + `(/` + segment + `){2,12})?)?)?` +
		`/providers/Microsoft\.Authorization/roleDefinitions/` + guidAnyCase + `$` +
		`|^/subscriptions/` + guidAnyCase + `(/resourceGroups/` + segment + `/resources)?$`)
	fetchQuery = regexp.MustCompile(`^api-version=` + apiVersion + `$`)
)

// FetchAllowed reports whether the gate azure may read path, as the URL
// escapes it, with rawQuery from ARMHost through the proxy process: a
// subscription, a role definition at any scope, or the list of a resource
// group's resources.
func FetchAllowed(path, rawQuery string) bool {
	return len(path) <= maxFetchPath && fetchPath.MatchString(path) && fetchQuery.MatchString(rawQuery)
}
