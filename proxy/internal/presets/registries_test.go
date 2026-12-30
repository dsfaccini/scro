package presets

import (
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/npm"
)

// TestRegistryPolicies walks the requests npm 11.21.3, twine, uv and Cargo
// send through each package registry preset: what runs alone, what asks, what
// a deny rule refuses and what no rule names.
func TestRegistryPolicies(t *testing.T) {
	const alone, asks, denied, refused = "alone", "asks", "denied", "refused"
	for _, tc := range []struct {
		preset             Preset
		method, host, path string
		want               string
	}{
		{NPM(), "GET", npm.Host, "/-/whoami", alone},
		{NPM(), "GET", npm.Host, "/-/ping", alone},
		{NPM(), "GET", npm.Host, "/left-pad", alone},
		{NPM(), "HEAD", npm.Host, "/left-pad", alone},
		{NPM(), "GET", npm.Host, "/@acme%2fweb", alone},
		{NPM(), "GET", npm.Host, "/@acme/web/-/web-1.0.0.tgz", alone},
		{NPM(), "GET", npm.Host, "/-/package/@acme%2fweb/dist-tags", alone},
		{NPM(), "GET", npm.Host, "/-/v1/search", alone},
		{NPM(), "GET", npm.Host, "/-/npm/v1/user", alone},
		// The web second factor: npm polls for its one-time password.
		{NPM(), "GET", npm.Host, "/-/v1/login/poll/3f2a", alone},
		{NPM(), "POST", npm.Host, "/-/npm/v1/security/advisories/bulk", alone},
		{NPM(), "POST", npm.Host, "/-/npm/v1/security/audits/quick", alone},
		{NPM(), "POST", npm.Host, "/-/stage/package/left-pad", alone},
		{NPM(), "POST", npm.Host, "/-/stage/package/@acme%2fweb", alone},
		{NPM(), "POST", npm.Host, "/-/stage/package/@acme/web", alone},

		{NPM(), "PUT", npm.Host, "/left-pad", asks},
		{NPM(), "PUT", npm.Host, "/@acme%2fweb", asks},
		{NPM(), "PUT", npm.Host, "/@acme%2Fweb", asks},
		{NPM(), "PUT", npm.Host, "/%40acme%2fweb", asks},
		{NPM(), "PUT", npm.Host, "/@acme/web", asks},
		{NPM(), "PUT", npm.Host, "/@acme%2fweb/", asks},
		{NPM(), "PUT", npm.Host, "/-/package/left-pad/dist-tags/latest", asks},
		{NPM(), "PUT", npm.Host, "/-/package/@acme%2fweb/dist-tags/latest", asks},
		{NPM(), "DELETE", npm.Host, "/-/package/@acme/web/dist-tags/beta", asks},
		{NPM(), "POST", npm.Host, "/-/package/@acme%2fweb/access", asks},
		{NPM(), "POST", npm.Host, "/-/package/@acme/web/access", asks},
		{NPM(), "POST", npm.Host, "/-/package/@acme%2fweb/trust", asks},
		{NPM(), "POST", npm.Host, "/-/package/@acme/web/trust", asks},
		{NPM(), "DELETE", npm.Host, "/-/package/@acme%2fweb/trust/t1", asks},
		{NPM(), "PUT", npm.Host, "/-/package/@acme%2fweb/collaborators/octo", asks},
		{NPM(), "DELETE", npm.Host, "/-/package/@acme/web/collaborators/octo", asks},
		{NPM(), "DELETE", npm.Host, "/left-pad/-rev/3-a", asks},
		{NPM(), "DELETE", npm.Host, "/@acme%2fweb/-rev/3-a", asks},
		{NPM(), "PUT", npm.Host, "/@acme/web/-rev/3-a", asks},
		{NPM(), "DELETE", npm.Host, "/left-pad/-/left-pad-1.0.0.tgz/-rev/3-a", asks},
		{NPM(), "DELETE", npm.Host, "/@acme/web/-/web-1.0.0.tgz/-rev/3-a", asks},

		{NPM(), "GET", npm.Host, "/-/npm/v1/tokens", denied},
		{NPM(), "GET", npm.Host, "/-%2fnpm%2fv1%2ftokens", denied},
		{NPM(), "POST", npm.Host, "/-/npm/v1/tokens", denied},
		{NPM(), "POST", npm.Host, "/-%2fnpm%2fv1%2ftokens", denied},
		{NPM(), "DELETE", npm.Host, "/-/npm/v1/tokens/token/abc", denied},
		{NPM(), "DELETE", npm.Host, "/-%2fnpm%2fv1%2ftokens%2ftoken%2fabc", denied},
		{NPM(), "POST", npm.Host, "/-/npm/v1/oidc/token/exchange/package/@acme%2fweb", denied},
		{NPM(), "POST", npm.Host, "/-/npm/v1/user", denied},
		{NPM(), "PUT", npm.Host, "/-/npm/v1/user", denied},
		{NPM(), "PUT", npm.Host, "/-%2fnpm%2fv1%2fuser", denied},
		{NPM(), "DELETE", npm.Host, "/-/npm/v1/user/tfa", denied},
		{NPM(), "GET", npm.Host, "/-/org/acme/user", denied},
		{NPM(), "PUT", npm.Host, "/-/team/acme/devs/user", denied},
		{NPM(), "PUT", npm.Host, "/-/user/org.couchdb.user:octo", denied},
		{NPM(), "DELETE", npm.Host, "/-/user/token/abc", denied},
		{NPM(), "POST", npm.Host, "/-/v1/login", denied},
		{NPM(), "POST", npm.Host, "/-%2fv1%2flogin", denied},
		{NPM(), "PUT", npm.Host, "/-/v1/login", denied},
		{NPM(), "PUT", npm.Host, "/-%2fv1%2flogin", denied},
		{NPM(), "POST", npm.Host, "/-/stage/s1/approve", refused},
		{NPM(), "POST", npm.Host, "/-/stage/package/@acme/web/approve", refused},

		{PyPI(), "POST", pypiUpload, "/legacy/", asks},
		{PyPI(), "POST", pypiUpload, "/legacy", asks},
		{PyPI(), "GET", pypiUpload, "/legacy/", refused},
		{PyPI(), "POST", pypiUpload, "/_/oidc/mint-token", refused},
		{PyPI(), "GET", pypiUpload, "/", refused},
		{TestPyPI(), "POST", testPyPI, "/legacy/", alone},
		{TestPyPI(), "POST", testPyPI, "/_/oidc/mint-token", denied},
		{TestPyPI(), "GET", testPyPI, "/simple/web/", refused},
		{TestPyPI(), "GET", testPyPI, "/manage/account/", refused},

		{CratesIO(), "GET", cratesIO, "/api/v1/crates", alone},
		{CratesIO(), "GET", cratesIO, "/api/v1/crates/serde/owners", alone},
		{CratesIO(), "GET", cratesIO, "/api/v1/users/octo", alone},
		{CratesIO(), "GET", cratesIO, "/api/v1/summary", alone},
		{CratesIO(), "PUT", cratesIO, "/api/v1/crates/new", asks},
		{CratesIO(), "DELETE", cratesIO, "/api/v1/crates/web/1.0.0/yank", asks},
		{CratesIO(), "PUT", cratesIO, "/api/v1/crates/web/1.0.0/unyank", asks},
		{CratesIO(), "PUT", cratesIO, "/api/v1/crates/web/owners", denied},
		{CratesIO(), "DELETE", cratesIO, "/api/v1/crates/web/owners", denied},
		{CratesIO(), "GET", cratesIO, "/api/v1/me/tokens", denied},
		{CratesIO(), "PUT", cratesIO, "/api/v1/me/tokens", denied},
		{CratesIO(), "POST", cratesIO, "/api/v1/trusted_publishing/github_configs", denied},
		{CratesIO(), "PUT", cratesIO, "/api/v1/trusted_publishing/tokens", denied},
		{CratesIO(), "DELETE", cratesIO, "/api/v1/crates/web", refused},
	} {
		// The proxy process reads an encoded slash on npm's host alone.
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.method, Host: tc.host, Path: tc.path, EncodedSlash: tc.host == npm.Host}, tc.preset.Allow, tc.preset.Ask, tc.preset.Deny)
		got := refused
		switch {
		case d.Allowed && d.AskRule:
			got = asks
		case d.Allowed:
			got = alone
		case d.MatchedRule != nil:
			got = denied
		}
		if got != tc.want {
			t.Errorf("%s %s %s%s: %s, want %s (%s)", tc.preset.Name, tc.method, tc.host, tc.path, got, tc.want, d.Reason)
		}
	}
}
