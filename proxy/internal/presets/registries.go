package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/npm"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// Presets for package registries. Reads run alone and a release asks the
// person through the generic gate. A route that hands out access which works
// without scro is denied, but npm's trusted publisher routes, which ask
// (C-package-registry-presets).

const (
	pypiUpload = "upload.pypi.org"
	testPyPI   = "test.pypi.org"
	cratesIO   = "crates.io"
)

// NPM returns the npm preset: the public registry, with a granular access
// token as a bearer token. Reads, the audit lookups npm install makes and
// staging a version run alone. Publishing, deprecating, unpublishing, dist-tag,
// visibility, maintainer and trusted publisher changes ask. Each rule that
// names a package has a form for "@scope%2fname" in one segment, which npm
// sends, and one for "@scope/name" in two, which the registry reads alike.
// Each call returns fresh slices.
// https://github.com/npm/cli (npm 11.21.3: lib/commands, libnpmpublish,
// libnpmaccess, npm-profile)
// https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md
func NPM() Preset {
	at := func(methods []string, path string) allowlist.Rule { return rule(npm.Host, methods, path) }
	put, del := []string{"PUT"}, []string{"DELETE"}
	putDelete := []string{"PUT", "DELETE"}
	writes := []string{"POST", "PUT", "PATCH", "DELETE"}
	const onNPM = "ask the person to do it on npmjs.com"
	const noLogin = "it logs in to npm and answers a token that works without scro"
	denyNotes := []DenyNote{
		{at(anyMethod, "/-/npm/v1/tokens/**"), "it creates, lists or revokes npm access tokens, which work without scro", onNPM},
		{at(anyMethod, "/-/npm/v1/oidc/**"), "it exchanges an identity token for an npm token that works without scro", ""},
		{at(writes, "/-/npm/v1/user/**"), "it changes the npm account's profile, password or second factor", onNPM},
		{at(anyMethod, "/-/org/**"), "it reads or changes who belongs to an npm organization", onNPM},
		{at(anyMethod, "/-/team/**"), "it reads or changes an npm team, its members or its packages", onNPM},
		{at(anyMethod, "/-/user/**"), "it reads an npm account, logs in to it or revokes its token", onNPM},
		// GET /-/v1/login/poll/* stays allowed: npm reads the one-time
		// password of a web second factor there.
		{at(post, "/-/v1/login"), noLogin, "keep the placeholder in ~/.npmrc, which needs no login"},
		{at(put, "/-/v1/login"), noLogin, "keep the placeholder in ~/.npmrc, which needs no login"},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "npm",
		Title: "npm",
		Allow: []allowlist.Rule{
			at(post, npm.AuditPaths[0]),
			at(post, npm.AuditPaths[1]),
			at(get, "/**"),
			// A staged version is public only once a maintainer approves it.
			at(post, "/-/stage/package/*"), at(post, "/-/stage/package/*/*"),
		},
		Ask: []allowlist.Rule{
			// Publish and deprecate send the same request.
			at(put, "/*"), at(put, "/*/*"),
			at(putDelete, "/-/package/*/dist-tags/*"), at(putDelete, "/-/package/*/*/dist-tags/*"),
			at(post, "/-/package/*/access"), at(post, "/-/package/*/*/access"),
			at(post, "/-/package/*/trust"), at(post, "/-/package/*/*/trust"),
			at(del, "/-/package/*/trust/*"), at(del, "/-/package/*/*/trust/*"),
			at(writes, "/-/package/*/collaborators/**"), at(writes, "/-/package/*/*/collaborators/**"),
			// Unpublish: DELETE the package, or PUT it without one version and
			// DELETE that version's tarball. A PUT here also changes the
			// maintainers.
			at(putDelete, "/*/-rev/*"), at(putDelete, "/*/*/-rev/*"),
			at(del, "/*/-/*/-rev/*"), at(del, "/*/*/-/*/-rev/*"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject:    []store.Injection{{Host: npm.Host, Scheme: store.SchemeBearer}},
		// actions/setup-node's .npmrc reads NODE_AUTH_TOKEN, bun publish reads
		// NPM_CONFIG_TOKEN, and NPM_TOKEN is the name npm's docs use. npm and
		// pnpm read none of them without an .npmrc line.
		Env:        []string{"NODE_AUTH_TOKEN", "NPM_CONFIG_TOKEN", "NPM_TOKEN"},
		SecretPage: "https://www.npmjs.com/settings/~/tokens/granular-access-tokens/new",
	}
}

// PyPI returns the PyPI preset: file uploads to upload.pypi.org with an API
// token, each of which asks. No other route of the host takes a credential,
// and the proxy process refuses it. Each call returns fresh slices.
// https://docs.pypi.org/api/upload/
// https://pypi.org/help/#apitoken
func PyPI() Preset {
	return Preset{
		Name:       "pypi",
		Title:      "PyPI",
		Allow:      []allowlist.Rule{},
		Ask:        []allowlist.Rule{rule(pypiUpload, post, "/legacy")},
		Deny:       []allowlist.Rule{},
		Inject:     []store.Injection{{Host: pypiUpload, Scheme: store.SchemeBasic, Name: "__token__"}},
		Env:        pypiEnv(),
		Setup:      pypiSetup(),
		SecretPage: "https://pypi.org/manage/account/token/",
	}
}

// TestPyPI returns the TestPyPI preset: file uploads to test.pypi.org, where
// no one installs a release from by default, run alone. The host also serves
// the site and the token exchange of trusted publishing, which the proxy
// process refuses. Each call returns fresh slices.
// https://packaging.python.org/en/latest/guides/using-testpypi/
func TestPyPI() Preset {
	oidc := rule(testPyPI, anyMethod, "/_/oidc/**")
	return Preset{
		Name:       "testpypi",
		Title:      "TestPyPI",
		Allow:      []allowlist.Rule{rule(testPyPI, post, "/legacy")},
		Deny:       []allowlist.Rule{oidc},
		DenyNotes:  []DenyNote{{oidc, "it exchanges an identity token for an upload token that works without scro", ""}},
		Inject:     []store.Injection{{Host: testPyPI, Scheme: store.SchemeBasic, Name: "__token__"}},
		Env:        pypiEnv(),
		Setup:      pypiSetup(),
		SecretPage: "https://test.pypi.org/manage/account/token/",
	}
}

// pypiEnv are the names twine (settings.py) and uv publish read a token from.
func pypiEnv() []string { return []string{"TWINE_PASSWORD", "UV_PUBLISH_TOKEN"} }

// pypiSetup names the user twine sends an API token under; uv sends it itself.
func pypiSetup() []string { return []string{"export TWINE_USERNAME=__token__"} }

// CratesIO returns the crates.io preset: the registry's web API, with an API
// token as the whole Authorization value, as Cargo sends it. Reads of crates
// and users run alone; publish, yank and unyank ask. Each call returns fresh
// slices.
// https://doc.rust-lang.org/cargo/reference/registry-web-api.html
// https://github.com/rust-lang/crates.io/blob/main/src/router.rs
func CratesIO() Preset {
	at := func(methods []string, path string) allowlist.Rule { return rule(cratesIO, methods, "/api/v1"+path) }
	put, del := []string{"PUT"}, []string{"DELETE"}
	const onCrates = "ask the person to do it on crates.io"
	denyNotes := []DenyNote{
		{at(put, "/crates/*/owners"), "it gives another account the right to publish the crate", onCrates},
		{at(del, "/crates/*/owners"), "it removes an owner of the crate", onCrates},
		{at(anyMethod, "/me/tokens/**"), "it creates, lists or revokes crates.io API tokens, which work without scro", onCrates},
		{at(anyMethod, "/trusted_publishing/**"), "it lets a CI workflow publish without scro, or answers a token that does", onCrates},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "crates-io",
		Title: "crates.io",
		Allow: []allowlist.Rule{
			at(get, "/crates/**"),
			at(get, "/users/**"),
			at(get, "/summary"),
		},
		Ask: []allowlist.Rule{
			at(put, "/crates/new"),
			at(del, "/crates/*/*/yank"),
			at(put, "/crates/*/*/unyank"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject:    []store.Injection{{Host: cratesIO, Scheme: store.SchemeHeader, Name: "Authorization"}},
		// https://doc.rust-lang.org/cargo/reference/config.html#credentials
		Env:        []string{"CARGO_REGISTRY_TOKEN"},
		SecretPage: "https://crates.io/settings/tokens/new",
	}
}
