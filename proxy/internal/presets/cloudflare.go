package presets

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/intake"
)

// ErrSecretPageParams is a credential request's secret page params that the
// preset refuses, or params for a preset whose secret page takes none.
var ErrSecretPageParams = errors.New("secret page params refused")

// CloudflarePermission is one entry of the permissionGroupKeys of
// Cloudflare's token page: a short key, such as dns, or a permission group's
// 32-hex id, and a type. Cloudflare ignores the type of an id.
type CloudflarePermission struct {
	Key  string `json:"key"`
	Type string `json:"type"`
}

// MaxCloudflarePermissions bounds the entries of one credential request's
// token page.
const MaxCloudflarePermissions = 32

var (
	cfPermissionKey   = regexp.MustCompile(`^(?:[a-z][a-z0-9_]{0,63}|[0-9a-f]{32})$`)
	cfPermissionTypes = []string{"read", "edit", "revoke", "run", "purge"}
)

// cloudflareTokenPage is the dashboard's account token page with perms
// preselected and the name scro, as "API token template URLs" builds it:
// https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template/.
// The dashboard asks which account when the person has several. No parameter
// sets the zones, the client IP filter or the expiry: the person sets them
// on the page. Pinned to docs/testdata/cloudflare_token.json.
func cloudflareTokenPage(perms []CloudflarePermission) string {
	if perms == nil {
		perms = []CloudflarePermission{}
	}
	// A slice of string pairs always marshals.
	keys, _ := json.Marshal(perms)
	return "https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=" + url.QueryEscape(string(keys)) + "&name=scro"
}

// cloudflareSecretPageFor builds the token page from a credential request's
// secret page params, {"permissions": [{"key", "type"}, …]}: 1 to
// MaxCloudflarePermissions entries, each key a short key or a group id, each
// type one of Cloudflare's five. An agent writes the params, so any other
// shape is refused, and the URL comes from cloudflareTokenPage, never from
// the agent's text.
func cloudflareSecretPageFor(params []byte) (string, error) {
	var in struct {
		Permissions []CloudflarePermission `json:"permissions"`
	}
	if err := intake.DecodeStrict(params, &in); err != nil {
		return "", fmt.Errorf("%w: they must be strict JSON, {\"permissions\": [{\"key\", \"type\"}, …]}", ErrSecretPageParams)
	}
	if n := len(in.Permissions); n == 0 || n > MaxCloudflarePermissions {
		return "", fmt.Errorf("%w: name 1 to %d permissions", ErrSecretPageParams, MaxCloudflarePermissions)
	}
	for _, p := range in.Permissions {
		if !cfPermissionKey.MatchString(p.Key) || !slices.Contains(cfPermissionTypes, p.Type) {
			return "", fmt.Errorf("%w: each key is a short key such as dns or a 32-hex permission group id, each type read, edit, revoke, run or purge", ErrSecretPageParams)
		}
	}
	return cloudflareTokenPage(in.Permissions), nil
}

// CloudflarePermissionsOf parses the permissionGroupKeys query parameter of a
// Cloudflare token page URL built by cloudflareTokenPage. Returns nil when
// absent or malformed.
func CloudflarePermissionsOf(secretPage string) []CloudflarePermission {
	if secretPage == "" {
		return nil
	}
	u, err := url.Parse(secretPage)
	if err != nil {
		return nil
	}
	raw := u.Query().Get("permissionGroupKeys")
	if raw == "" {
		return nil
	}
	var perms []CloudflarePermission
	if err := json.Unmarshal([]byte(raw), &perms); err != nil {
		return nil
	}
	return perms
}
