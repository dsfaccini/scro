package gcp

import (
	"bytes"
	"regexp"
	"strings"
)

// API names one API of the Google host table by its discovery name.
type API string

const (
	APIVertex          API = "aiplatform"
	APISpeech          API = "speech"
	APIStorage         API = "storage"
	APIIAM             API = "iam"
	APIResourceManager API = "cloudresourcemanager"
)

// TokenHost is the host of Google's token endpoint. The proxy process answers
// it itself and forwards nothing (docs/design/google-cloud.md §2.3).
const TokenHost = "oauth2.googleapis.com"

// SearchConsoleHost is the host of the Google Search Console API. Kept apart
// from the Google host table (gate gcp) so a Search Console service account or
// OAuth root cannot reach Cloud Storage, IAM, or Vertex AI.
const SearchConsoleHost = "searchconsole.googleapis.com"

// LocationPattern is {l}: a Google Cloud location as a Vertex AI host names
// it, such as us-central1, europe-west4 or northamerica-northeast1, or the
// multi-regions us and eu.
const LocationPattern = `^([a-z]+-[a-z]+[0-9]+|us|eu)$`

var locationPattern = regexp.MustCompile(LocationPattern)

// Row is one row of the Google host table: the API a host serves and, for a
// regional Vertex AI host, its location.
type Row struct {
	API      API    `json:"api"`
	Location string `json:"location,omitempty"`
}

// Lookup returns the row of the Google host table for host, a lowercase host
// name with no port or with port 443. TokenHost is not a row: no API is
// served there.
func Lookup(host string) (Row, bool) {
	name := strings.TrimSuffix(host, ":443")
	// The multi-region hosts google-genai and the Anthropic Vertex client use.
	switch name {
	case "aiplatform.us.rep.googleapis.com":
		return Row{API: APIVertex, Location: "us"}, true
	case "aiplatform.eu.rep.googleapis.com":
		return Row{API: APIVertex, Location: "eu"}, true
	}
	label, ok := strings.CutSuffix(name, ".googleapis.com")
	if !ok || strings.Contains(label, ".") {
		return Row{}, false
	}
	switch label {
	case "aiplatform":
		return Row{API: APIVertex}, true
	case "speech":
		return Row{API: APISpeech}, true
	case "storage":
		return Row{API: APIStorage}, true
	case "iam":
		return Row{API: APIIAM}, true
	case "cloudresourcemanager":
		return Row{API: APIResourceManager}, true
	}
	if l, ok := strings.CutSuffix(label, "-aiplatform"); ok && locationPattern.MatchString(l) {
		return Row{API: APIVertex, Location: l}, true
	}
	if l, ok := strings.CutSuffix(label, "-speech"); ok && locationPattern.MatchString(l) {
		return Row{API: APISpeech, Location: l}, true
	}
	return Row{}, false
}

// IsGoogleAPIsHost reports whether host, a lowercase host name with no port or
// with port 443, is a subdomain of googleapis.com.
func IsGoogleAPIsHost(host string) bool {
	name := strings.TrimSuffix(host, ":443")
	label, ok := strings.CutSuffix(name, ".googleapis.com")
	return ok && label != "" && !strings.HasPrefix(label, ".") && !strings.HasSuffix(label, ".") && !strings.Contains(label, "..") && !strings.Contains(label, ":")
}

// IsToken reports whether host is TokenHost.
func IsToken(host string) bool {
	return strings.TrimSuffix(host, ":443") == TokenHost
}

// IsSearchConsole reports whether host is SearchConsoleHost.
func IsSearchConsole(host string) bool {
	return strings.TrimSuffix(host, ":443") == SearchConsoleHost
}

// mintGuarded lists, per API, the path prefix whose answers the mint guard
// checks and the JSON keys that mark a new credential there
// (docs/design/google-cloud.md §3 item 6): the secret members of the locked
// rows' responses on the Google host table.
var mintGuarded = []struct {
	api     API
	path    *regexp.Regexp
	markers []string
}{
	// Service account keys (privateKeyData), OAuth client secrets
	// (clientSecret), SCIM tenant tokens (securityToken), and signJwt and
	// signBlob answers (signedJwt, signedBlob).
	{APIIAM, regexp.MustCompile(`^/`), []string{"privateKeyData", "clientSecret", "securityToken", "signedJwt", "signedBlob"}},
	{APIStorage, regexp.MustCompile(`^/storage/v1/projects/[^/]+/hmacKeys(/|$)`), []string{"secret"}},
	// Feature view fetch tokens and notebook runtime and execution job tokens.
	{APIVertex, regexp.MustCompile(`:(generateFetchAccessToken|generateAccessToken)$`), []string{"accessToken"}},
}

// MintGuarded reports whether the mint guard checks the answer of a request
// for path on r's host. path is the decoded path without the query, as the
// gate reads it, so an escaped letter cannot slip past (C338).
func (r Row) MintGuarded(path string) bool {
	for _, g := range mintGuarded {
		if g.api == r.API && g.path.MatchString(path) {
			return true
		}
	}
	return false
}

// MintMarker returns the first marker body carries as a JSON key in an
// answer to a request for path on r's host, or "" for none. A quoted marker
// anywhere matches, which fails closed.
func (r Row) MintMarker(path string, body []byte) string {
	for _, g := range mintGuarded {
		if g.api != r.API || !g.path.MatchString(path) {
			continue
		}
		for _, m := range g.markers {
			if bytes.Contains(body, []byte(`"`+m+`"`)) {
				return m
			}
		}
	}
	return ""
}
