package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// GoogleWorkspace returns the preset google-workspace: Gmail, Drive and
// Calendar, every call classified by the gate googleworkspace, plus Google's
// token host, which the proxy process answers itself. www.googleapis.com
// serves many other APIs, so its rules name Drive's and Calendar's paths. The
// secret is a Google root of kind authorized_user, which a person's own OAuth
// client signed in; the proxy process exchanges it for access tokens of the
// scopes the record holds. Each call returns fresh slices.
func GoogleWorkspace() Preset {
	var allow []allowlist.Rule
	var inject []store.Injection
	for _, host := range []string{workspace.GmailHost, workspace.APIHost} {
		for _, prefix := range workspace.Prefixes(host) {
			allow = append(allow, rule(host, anyMethod, prefix+"**"))
		}
		inject = append(inject, store.Injection{Host: host, Scheme: store.SchemeGoogleOAuth})
	}
	return Preset{
		Name:  "google-workspace",
		Title: "Google Workspace",
		// google-auth refreshes the placeholder file here.
		Allow:  append(allow, rule(gcp.TokenHost, post, "/token")),
		Deny:   []allowlist.Rule{},
		Inject: append(inject, store.Injection{Host: gcp.TokenHost, Scheme: store.SchemeGoogleOAuth}),
		// gog reads GOG_ACCESS_TOKEN and gws GOOGLE_WORKSPACE_CLI_TOKEN as
		// the access token they send.
		Env:        []string{"GOG_ACCESS_TOKEN", "GOOGLE_WORKSPACE_CLI_TOKEN"},
		Gate:       workspace.Gate,
		SecretPage: "https://console.cloud.google.com/auth/clients",
	}
}
