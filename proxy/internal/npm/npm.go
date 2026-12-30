// Package npm holds the facts of the npm registry the proxy process needs
// besides the preset npm: its host and the error shape its clients print.
package npm

import "encoding/json"

// Host is npm's public registry. A scoped package's name travels in one path
// segment there, "@scope%2fname" (npm-package-arg escapedName), so the proxy
// process lets a %2F through inside a segment on it.
const Host = "registry.npmjs.org"

// AuditPaths are the routes npm install and npm audit post the dependency list
// to, which read advisories and change nothing (@npmcli/arborist
// lib/audit-report.js).
var AuditPaths = []string{"/-/npm/v1/security/advisories/bulk", "/-/npm/v1/security/audits/quick"}

// DeclaredNames are the npm request headers the proxy process forwards on
// Host: the one-time password of an account's second factor, and the kind of
// second factor the client can complete, without which the registry offers no
// web login (npm-registry-fetch lib/index.js getHeaders).
var DeclaredNames = []string{"npm-otp", "npm-auth-type"}

// CredentialNames are the declared headers that carry a credential: a request
// record keeps their names with the values redacted.
var CredentialNames = []string{"npm-otp"}

// RefusalBody is a refusal in the registry's error shape. npm prints only the
// member error of a failed request's body (npm-registry-fetch lib/errors.js
// HttpErrorGeneral); message is the member scro's other refusals carry.
func RefusalBody(msg string) []byte {
	body, _ := json.Marshal(map[string]string{"error": msg, "message": msg})
	return append(body, '\n')
}

// GateRefusal is body, the generic gate's answer {"message", "documentation_url"}
// to a request it does not allow, with its message in the member npm prints
// too. A body of another shape stays as it is.
func GateRefusal(body []byte) []byte {
	var d struct {
		Error            string `json:"error"`
		Message          string `json:"message"`
		DocumentationURL string `json:"documentation_url,omitempty"`
	}
	if err := json.Unmarshal(body, &d); err != nil || d.Message == "" {
		return body
	}
	d.Error = d.Message
	out, err := json.Marshal(d)
	if err != nil {
		return body
	}
	return out
}
