// Package workspace is what the proxy process knows of Google Workspace: the
// hosts and paths a Google Workspace credential attaches on, the checks before
// the gate, the two read-through lookups and the mail preview. It shares the
// Google root, the exchange and the token host with internal/gcp. Pure.
package workspace

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/gcp"
)

// Gate is the gate id the preset google-workspace carries.
const Gate = "googleworkspace"

const (
	// GmailHost serves the Gmail API.
	GmailHost = "gmail.googleapis.com"
	// APIHost serves Drive and Calendar beside many other Google APIs, so a
	// credential attaches only under Prefixes there.
	APIHost = "www.googleapis.com"
)

// SealsRoot reports whether a credential of gate seals a Google root, whose
// access tokens the proxy process attaches: the gates gcp and googleworkspace.
func SealsRoot(gate string) bool { return gate == gcp.Gate || gate == Gate }

// DeclaredNames are the gate googleworkspace's declared headers, sorted (C5,
// docs/testdata/googleworkspace_headers.json): the quota project and a
// resumable upload's start.
var DeclaredNames = []string{
	"x-goog-request-params",
	"x-goog-user-project",
	"x-upload-content-length",
	"x-upload-content-type",
}

// prefixes are the paths of each host a credential attaches under.
var prefixes = map[string][]string{
	GmailHost: {"/gmail/v1/", "/upload/gmail/v1/"},
	APIHost:   {"/drive/v3/", "/upload/drive/v3/", "/resumable/upload/drive/v3/", "/calendar/v3/"},
}

// Prefixes are the path prefixes under which a credential attaches on host, a
// lowercase host name with no port or with port 443; nil for a host Google
// Workspace is not served on.
func Prefixes(host string) []string { return prefixes[strings.TrimSuffix(host, ":443")] }

// IsHost reports whether host, as Prefixes takes it, is a Google Workspace
// host.
func IsHost(host string) bool { return Prefixes(host) != nil }

// Route is why the proxy process refuses a request to a path of a Google
// Workspace host whatever it carries, or RouteOK.
type Route int

const (
	RouteOK Route = iota
	// RouteBatch: a batch of calls in one body.
	RouteBatch
	// RouteLegacyToken: a token endpoint older than gcp.TokenURL.
	RouteLegacyToken
	// RouteDriveV2: Drive's API version 2.
	RouteDriveV2
	// RouteResumableMail: a Gmail upload whose message arrives after the
	// request the gate would decide.
	RouteResumableMail
)

var (
	batchPath       = regexp.MustCompile(`(?i)^/batch(/|$)`)
	legacyTokenPath = regexp.MustCompile(`(?i)^/(oauth2/v[0-9]+/token|o/oauth2/token)/*$`)
	driveV2Path     = regexp.MustCompile(`(?i)^/((resumable/)?upload/)?drive/v2(beta|internal)?/`)
	mailUploadPath  = regexp.MustCompile(`(?i)^/(resumable/)?upload/gmail/`)
)

// CheckRoute returns the refusal of a request for u by its path and query.
func CheckRoute(u *url.URL) Route {
	path := collapse(u.Path)
	switch {
	case batchPath.MatchString(path):
		return RouteBatch
	case legacyTokenPath.MatchString(path):
		return RouteLegacyToken
	case driveV2Path.MatchString(path):
		return RouteDriveV2
	}
	if m := mailUploadPath.FindStringSubmatch(path); m != nil {
		q := u.Query()
		if m[1] != "" || q.Has("upload_id") {
			return RouteResumableMail
		}
		for _, name := range []string{"uploadType", "upload_protocol"} {
			for _, v := range q[name] {
				if strings.EqualFold(v, "resumable") {
					return RouteResumableMail
				}
			}
		}
	}
	return RouteOK
}

// Attaches reports whether a credential attaches on u, a URL on a Google
// Workspace host: its path is under one of Prefixes and holds no empty
// segment, which the gate and Google could read apart.
func Attaches(u *url.URL) bool {
	if strings.Contains(u.Path, "//") || strings.HasSuffix(u.Path, "/") {
		return false
	}
	for _, p := range Prefixes(u.Host) {
		if strings.HasPrefix(u.Path, p) {
			return true
		}
	}
	return false
}

// collapse joins repeated slashes of path, as a lenient server reads them.
func collapse(path string) string {
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	return path
}

var (
	drivePath = regexp.MustCompile(`^/drive/v3/files/[^/]+$`)
	eventPath = regexp.MustCompile(`^/calendar/v3/calendars/[^/]+/events/[^/]+$`)
)

// Lookup reports whether u is one of the gate's two read-through lookups, a
// Drive file with the one query supportsAllDrives=true, or a Calendar event
// with none. method is the lookup's method. files/generateCseToken and
// files/generateIds answer something other than a file, and events/watch no
// event.
func Lookup(method string, u *url.URL) bool {
	if method != http.MethodGet || u.Host != APIHost || u.ForceQuery {
		return false
	}
	path := u.EscapedPath()
	last := u.Path[strings.LastIndexByte(u.Path, '/')+1:]
	switch {
	case drivePath.MatchString(path):
		return u.RawQuery == "supportsAllDrives=true" && last != "generateCseToken" && last != "generateIds"
	case eventPath.MatchString(path):
		return u.RawQuery == "" && last != "watch" && last != "import" && last != "quickAdd"
	}
	return false
}
