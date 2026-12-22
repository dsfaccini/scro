// Package passroute is the pass route table: the methods and paths on a
// credentialed host that the proxy process forwards with no credential and no
// gate call, since what authorizes them is a value the client already holds
// (docs/ARCHITECTURE.md "Pass routes"). A route is a row of this table, never
// a field of a credential record: it reaches no stored credential. Pure.
package passroute

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// Route is what the proxy process does with a request on a pass route.
type Route struct {
	// Name says what authorizes the route, for the request log.
	Name string
	// Headers are the request headers it forwards besides the forwarded
	// headers, lowercase.
	Headers []string
}

// row is one row of the table: a host, the methods, the escaped path and
// what the query must be.
type row struct {
	host    string
	methods []string
	path    *regexp.Regexp
	query   func(url.Values, string) bool
	route   Route
}

var (
	// uploadSession: a Cloud Storage resumable upload's continuation, whose
	// session URI authorizes it by its upload_id (C330,
	// docs/design/google-cloud.md §3 item 5).
	uploadSession = Route{Name: "upload session", Headers: append([]string{"content-range"}, gcp.DeclaredNames...)}
	// driveUploadSession: a Drive resumable upload's continuation, which its
	// session URI authorizes the same way.
	driveUploadSession = Route{Name: "upload session", Headers: append([]string{"content-range"}, workspace.DeclaredNames...)}
	// uploadToken: a Workers assets or Pages upload, which carries the upload
	// token Cloudflare minted for one upload session as its own bearer
	// (docs/design/cloudflare.md §7.3).
	uploadToken = Route{Name: "upload token", Headers: []string{"authorization"}}
	// volumeToken: an E2B volume content call on api.e2b.app/volumecontent/...,
	// which authenticates with the per-volume JWT returned by /volumes rather
	// than the team X-API-Key (spec/openapi-volumecontent.yml).
	volumeToken = Route{Name: "volume token", Headers: []string{"authorization"}}
	// uploadURL: a Slack file upload, whose URL files.getUploadURLExternal
	// answered authorizes it. It forwards no Authorization, so a client that
	// sends its placeholder there sends Slack none.
	uploadURL = Route{Name: "upload URL"}
)

func noQuery(q url.Values, raw string) bool { return raw == "" }

func hasPathQuery(q url.Values, _ string) bool { return len(q["path"]) == 1 && q.Get("path") != "" }

func oneUploadID(q url.Values, _ string) bool {
	return len(q["upload_id"]) == 1 && q.Get("upload_id") != ""
}

var table = []row{
	{
		host: "storage.googleapis.com", methods: []string{http.MethodPut, http.MethodPost, http.MethodDelete},
		path:  regexp.MustCompile(`^/(resumable/)?upload/storage/v1/b/`),
		query: oneUploadID, route: uploadSession,
	},
	{
		host: workspace.APIHost, methods: []string{http.MethodPut, http.MethodPost, http.MethodDelete},
		path:  regexp.MustCompile(`^/(resumable/)?upload/drive/v3/files(/[^/]+)?$`),
		query: oneUploadID, route: driveUploadSession,
	},
	// Wrangler's batch upload sends ?base64=true; its single-asset mode,
	// which the session's JWT turns on, posts each file to its hash
	// (deploy-helpers deploy/helpers/assets.ts, absent from the OpenAPI).
	{
		host: cloudflare.Host, methods: []string{http.MethodPost},
		path:  regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/workers/assets/upload$`),
		query: func(_ url.Values, raw string) bool { return raw == "base64=true" },
		route: uploadToken,
	},
	{
		host: cloudflare.Host, methods: []string{http.MethodPost},
		path:  regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/workers/assets/upload/[0-9a-f]{32}$`),
		query: noQuery, route: uploadToken,
	},
	{
		host: cloudflare.Host, methods: []string{http.MethodPost},
		path:  regexp.MustCompile(`^/client/v4/pages/assets/(check-missing|upload|upsert-hashes)$`),
		query: noQuery, route: uploadToken,
	},
	// E2B volume content API on api.e2b.app: every route takes a per-volume
	// bearer JWT and a required path query parameter (openapi-volumecontent.yml).
	{
		host: "api.e2b.app", methods: []string{http.MethodGet, http.MethodPatch, http.MethodDelete},
		path:  regexp.MustCompile(`^/volumecontent/[A-Za-z0-9_-]+/path$`),
		query: hasPathQuery, route: volumeToken,
	},
	{
		host: "api.e2b.app", methods: []string{http.MethodGet, http.MethodPost},
		path:  regexp.MustCompile(`^/volumecontent/[A-Za-z0-9_-]+/dir$`),
		query: hasPathQuery, route: volumeToken,
	},
	{
		host: "api.e2b.app", methods: []string{http.MethodGet, http.MethodPut},
		path:  regexp.MustCompile(`^/volumecontent/[A-Za-z0-9_-]+/file$`),
		query: hasPathQuery, route: volumeToken,
	},
	// https://docs.slack.dev/messaging/working-with-files
	{
		host: slack.FilesHost, methods: []string{http.MethodPost},
		path:  regexp.MustCompile(`^/upload/v1/[^/]+$`),
		query: noQuery, route: uploadURL,
	},
}

// Lookup returns the pass route a request with method to u is on, matched on
// u's host, its escaped path and its query. A path that holds an encoding
// where the row names a fixed segment is no pass route.
func Lookup(method string, u *url.URL) (Route, bool) {
	for _, r := range table {
		if u.Host != r.host || !slices.Contains(r.methods, method) || !r.path.MatchString(u.EscapedPath()) {
			continue
		}
		if q, err := url.ParseQuery(u.RawQuery); err == nil && !u.ForceQuery && r.query(q, u.RawQuery) {
			return r.route, true
		}
	}
	return Route{}, false
}
