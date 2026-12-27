package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// GoogleSearchConsole returns the preset google-search-console: read-only
// Search Console queries (sites, sitemaps, searchAnalytics/query, and URL
// inspection) allowed by default, and site/sitemap writes (PUT and DELETE)
// gated by passkey ask rules through the generic gate. Uses google_oauth with
// a service account JSON key or authorized_user OAuth root, plus Google's
// token host for placeholder refresh, kept separate from broad gcp ADC.
// Service-account exchanges request webmasters.readonly for reads and
// webmasters for passkey-approved writes. Each call returns fresh slices.
// https://developers.google.com/webmaster-tools/v1/api_reference_index
func GoogleSearchConsole() Preset {
	sc := gcp.SearchConsoleHost
	putDel := []string{"PUT", "DELETE"}
	return Preset{
		Name:  "google-search-console",
		Title: "Google Search Console",
		Allow: []allowlist.Rule{
			// Sites, individual site metadata, sitemaps list, and single sitemap reads.
			rule(sc, get, "/webmasters/v3/sites/**"),
			// Search Analytics query (including generativeAi scope).
			rule(sc, post, "/webmasters/v3/sites/*/searchAnalytics/query"),
			// URL Inspection API.
			rule(sc, post, "/v1/urlInspection/index:inspect"),
			// google-auth refreshes the placeholder token here.
			rule(gcp.TokenHost, post, "/token"),
		},
		Ask: []allowlist.Rule{
			rule(sc, putDel, "/webmasters/v3/sites/*"),
			rule(sc, putDel, "/webmasters/v3/sites/*/sitemaps/*"),
		},
		Deny: []allowlist.Rule{},
		Inject: []store.Injection{
			{Host: sc, Scheme: store.SchemeGoogleOAuth},
			{Host: gcp.TokenHost, Scheme: store.SchemeGoogleOAuth},
		},
		Env:        []string{"GOOGLE_SEARCH_CONSOLE_ACCESS_TOKEN"},
		SecretPage: "https://console.cloud.google.com/iam-admin/serviceaccounts",
	}
}
