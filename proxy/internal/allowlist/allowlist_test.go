package allowlist

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	tests := []struct {
		name string
		rule Rule
		ok   bool
	}{
		{"simple", Rule{"api.github.com", []string{"GET"}, "/repos/*/*/pulls"}, true},
		{"any method", Rule{"api.github.com", []string{"*"}, "/**"}, true},
		{"root", Rule{"api.github.com", []string{"GET"}, "/"}, true},
		{"port", Rule{"ghe.example.com:8443", []string{"GET"}, "/api/v3/**"}, true},
		{"ipv4", Rule{"10.0.0.1", []string{"GET"}, "/"}, true},
		{"several methods", Rule{"a.example", []string{"GET", "POST"}, "/x"}, true},
		{"uppercase host", Rule{"API.github.com", []string{"GET"}, "/"}, false},
		{"empty host", Rule{"", []string{"GET"}, "/"}, false},
		{"host with scheme", Rule{"https://api.github.com", []string{"GET"}, "/"}, false},
		{"host with path", Rule{"api.github.com/x", []string{"GET"}, "/"}, false},
		{"host wildcard", Rule{"*.github.com", []string{"GET"}, "/"}, false},
		{"host trailing dot", Rule{"api.github.com.", []string{"GET"}, "/"}, false},
		{"host bad port", Rule{"api.github.com:0", []string{"GET"}, "/"}, false},
		{"host big port", Rule{"api.github.com:65536", []string{"GET"}, "/"}, false},
		{"host empty port", Rule{"api.github.com:", []string{"GET"}, "/"}, false},
		{"host leading zero port", Rule{"api.github.com:0443", []string{"GET"}, "/"}, false},
		{"host label dash", Rule{"-a.example", []string{"GET"}, "/"}, false},
		{"lowercase method", Rule{"a.example", []string{"get"}, "/"}, false},
		{"no methods", Rule{"a.example", nil, "/"}, false},
		{"empty method", Rule{"a.example", []string{""}, "/"}, false},
		{"star with others", Rule{"a.example", []string{"*", "GET"}, "/"}, false},
		{"method with space", Rule{"a.example", []string{"GET "}, "/"}, false},
		{"relative path", Rule{"a.example", []string{"GET"}, "repos"}, false},
		{"empty path", Rule{"a.example", []string{"GET"}, ""}, false},
		{"double star middle", Rule{"a.example", []string{"GET"}, "/a/**/b"}, false},
		{"prefix star", Rule{"a.example", []string{"GET"}, "/a/b*"}, true},
		{"suffix star", Rule{"a.example", []string{"GET"}, "/a/*b/c"}, true},
		{"inner star", Rule{"a.example", []string{"GET"}, "/a/b*c"}, true},
		{"several stars", Rule{"a.example", []string{"GET"}, "/a/*b*c*/**"}, true},
		{"double star after text", Rule{"a.example", []string{"GET"}, "/a**"}, false},
		{"double star before text", Rule{"a.example", []string{"GET"}, "/**b"}, false},
		{"double star inside text", Rule{"a.example", []string{"GET"}, "/a**b"}, false},
		{"star and double star", Rule{"a.example", []string{"GET"}, "/a*b**"}, false},
		{"glob with encoded slash", Rule{"a.example", []string{"GET"}, "/a*%2fb"}, false},
		{"glob with backslash", Rule{"a.example", []string{"GET"}, `/a*\b`}, false},
		{"glob with null", Rule{"a.example", []string{"GET"}, "/a*\x00"}, false},
		{"glob beside dotdot", Rule{"a.example", []string{"GET"}, "/a*/../b"}, false},
		{"triple star", Rule{"a.example", []string{"GET"}, "/a/***"}, false},
		{"duplicate slash", Rule{"a.example", []string{"GET"}, "/a//b"}, false},
		{"trailing slash", Rule{"a.example", []string{"GET"}, "/a/"}, false},
		{"dot segment", Rule{"a.example", []string{"GET"}, "/a/./b"}, false},
		{"dotdot segment", Rule{"a.example", []string{"GET"}, "/a/../b"}, false},
		{"percent", Rule{"a.example", []string{"GET"}, "/a%2fb"}, false},
		{"backslash", Rule{"a.example", []string{"GET"}, `/a\b`}, false},
		{"query", Rule{"a.example", []string{"GET"}, "/a?b"}, false},
		{"space", Rule{"a.example", []string{"GET"}, "/a b"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.rule)
			if (err == nil) != tt.ok {
				t.Fatalf("Validate(%+v) = %v, want ok=%v", tt.rule, err, tt.ok)
			}
		})
	}
}

func TestRuleJSONShape(t *testing.T) {
	b, err := json.Marshal(Rule{Host: "api.github.com", Methods: []string{"GET"}, Path: "/**"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `{"host":"api.github.com","methods":["GET"],"path":"/**"}`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func r(host, methods, path string) Rule {
	return Rule{Host: host, Methods: strings.Split(methods, ","), Path: path}
}

func TestMatch(t *testing.T) {
	const gh = "api.github.com"
	allow := []Rule{
		r(gh, "GET,POST", "/repos/*/*/pulls"),
		r(gh, "PUT", "/repos/*/*/pulls/*/merge"),
		r(gh, "*", "/graphql"),
		r(gh, "GET", "/users/**"),
		r("ghe.example.com:8443", "GET", "/api/v3/**"),
		r("root.example", "GET", "/"),
	}
	deny := []Rule{
		r(gh, "POST", "/app/installations/*/access_tokens"),
		r(gh, "*", "/users/*/secret"),
		r(gh, "GET", "/users/blocked/**"),
	}
	tests := []struct {
		name   string
		method string
		host   string
		path   string
		want   bool
	}{
		// Plain matches.
		{"exact", "GET", gh, "/repos/o/r/pulls", true},
		{"second method", "POST", gh, "/repos/o/r/pulls", true},
		{"method not listed", "DELETE", gh, "/repos/o/r/pulls", false},
		{"star method", "PATCH", gh, "/graphql", true},
		{"no rule", "GET", gh, "/orgs/o", false},
		{"root rule", "GET", "root.example", "/", true},
		{"root rule with slashes", "GET", "root.example", "///", true},
		{"root rule other path", "GET", "root.example", "/x", false},

		// * matches exactly one segment.
		{"star one segment", "PUT", gh, "/repos/o/r/pulls/1/merge", true},
		{"star zero segments", "PUT", gh, "/repos/o/r/pulls/merge", false},
		{"star two segments", "PUT", gh, "/repos/o/r/pulls/1/2/merge", false},
		{"too few segments", "GET", gh, "/repos/o/pulls", false},
		{"too many segments", "GET", gh, "/repos/o/r/pulls/1", false},

		// ** matches zero or more trailing segments.
		{"double star zero", "GET", gh, "/users", true},
		{"double star one", "GET", gh, "/users/octocat", true},
		{"double star many", "GET", gh, "/users/octocat/repos/x", true},
		{"double star prefix mismatch", "GET", gh, "/usersx/octocat", false},

		// Case folding.
		{"path case", "GET", gh, "/REPOS/o/r/PULLS", true},
		{"host case", "GET", "API.GitHub.com", "/repos/o/r/pulls", true},
		{"method case", "get", gh, "/repos/o/r/pulls", true},
		{"deny path case", "POST", gh, "/App/Installations/1/ACCESS_TOKENS", false},
		{"deny method case", "post", gh, "/app/installations/1/access_tokens", false},

		// Duplicate and trailing slashes.
		{"trailing slash", "GET", gh, "/repos/o/r/pulls/", true},
		{"duplicate slashes", "GET", gh, "//repos//o///r/pulls", true},
		{"deny trailing slash", "GET", gh, "/users/o/secret/", false},
		{"deny duplicate slash", "GET", gh, "/users//o//secret", false},

		// Dot segments refuse the request.
		{"dot segment", "GET", gh, "/repos/o/./r/pulls", false},
		{"dotdot segment", "GET", gh, "/repos/o/x/../r/pulls", false},
		{"dotdot escaping deny", "GET", gh, "/users/o/x/../secret", false},
		{"trailing dot segment", "GET", gh, "/users/o/.", false},
		{"trailing dotdot", "GET", gh, "/users/o/..", false},
		{"dot in name is fine", "GET", gh, "/users/o.k", true},
		{"three dots is a name", "GET", gh, "/users/...", true},

		// Percent-encoded / \ . in any case, and double encoding.
		{"encoded slash lower", "GET", gh, "/repos/o%2fr/x/pulls", false},
		{"encoded slash upper", "GET", gh, "/repos/o%2Fr/x/pulls", false},
		{"encoded backslash lower", "GET", gh, "/repos/o%5cr/x/pulls", false},
		{"encoded backslash upper", "GET", gh, "/repos/o%5Cr/x/pulls", false},
		{"encoded dot lower", "GET", gh, "/users/%2e%2e", false},
		{"encoded dot upper", "GET", gh, "/users/%2E", false},
		{"encoded dot in name", "GET", gh, "/users/a%2Eb", false},
		{"double encoded slash", "GET", gh, "/repos/o%252fr/x/pulls", false},
		{"double encoded dot", "GET", gh, "/users/%252e%252e", false},
		{"encoded percent", "GET", gh, "/users/100%25", false},
		{"truncated encoding", "GET", gh, "/users/a%2", false},
		{"truncated encoding end", "GET", gh, "/users/a%", false},
		{"bad hex", "GET", gh, "/users/a%zz", false},
		{"encoded null", "GET", gh, "/users/a%00", false},
		{"encoded letter decodes", "GET", gh, "/repos/o/r/pull%73", true},
		{"encoded letter cannot dodge deny", "POST", gh, "/app/installations/1/acc%65ss_tokens", false},
		{"encoded letter dodging deny lowercase hex", "GET", gh, "/users/o/s%65cret", false},
		{"encoded space allowed", "GET", gh, "/users/a%20b", true},
		{"encoded utf8 allowed", "GET", gh, "/users/caf%C3%A9", true},

		// Raw characters a router may treat specially.
		{"raw backslash", "GET", gh, `/users\o`, false},
		{"raw backslash segment", "GET", gh, `/users/o\..\secret`, false},
		{"raw semicolon", "GET", gh, "/users;x/o", false},
		{"raw hash", "GET", gh, "/users/o#x", false},
		{"raw space", "GET", gh, "/users/a b", false},
		{"raw tab", "GET", gh, "/users/a\tb", false},
		{"raw non-ascii", "GET", gh, "/users/café", false},
		{"relative path", "GET", gh, "users/o", false},
		{"empty path", "GET", gh, "", false},
		{"absolute form", "GET", gh, "https://api.github.com/users/o", false},

		// Query strings are ignored for matching.
		{"query ignored", "GET", gh, "/repos/o/r/pulls?state=open&per_page=100", true},
		{"query with slash", "GET", gh, "/repos/o/r/pulls?x=/../../app", true},
		{"query with encoded", "GET", gh, "/repos/o/r/pulls?x=%2f%2e%25", true},
		{"query cannot unlock path", "GET", gh, "/orgs/o?/repos/o/r/pulls", false},
		{"query does not dodge deny", "POST", gh, "/app/installations/1/access_tokens?x=1", false},
		{"empty query", "GET", gh, "/repos/o/r/pulls?", true},

		// Ports.
		{"implicit 443", "GET", gh + ":443", "/repos/o/r/pulls", true},
		{"other port", "GET", gh + ":8443", "/repos/o/r/pulls", false},
		{"explicit port rule", "GET", "ghe.example.com:8443", "/api/v3/x", true},
		{"explicit port rule default port", "GET", "ghe.example.com", "/api/v3/x", false},
		{"explicit port rule 443", "GET", "ghe.example.com:443", "/api/v3/x", false},
		{"bad port", "GET", gh + ":x", "/repos/o/r/pulls", false},
		{"empty host", "GET", "", "/repos/o/r/pulls", false},
		{"host trailing dot", "GET", gh + ".", "/repos/o/r/pulls", false},
		{"other host", "GET", "uploads.github.com", "/repos/o/r/pulls", false},
		{"host suffix", "GET", "evil-api.github.com", "/repos/o/r/pulls", false},

		// Deny wins over allow.
		{"deny over double star", "GET", gh, "/users/o/secret", false},
		{"deny any method", "DELETE", gh, "/users/o/secret", false},
		{"deny double star zero", "GET", gh, "/users/blocked", false},
		{"deny double star many", "GET", gh, "/users/blocked/a/b", false},
		{"deny only its method", "GET", gh, "/app/installations/1/access_tokens", false},
		{"deny sibling allowed", "GET", gh, "/users/o/secrets", true},

		// HEAD matches GET rules, both allow and deny.
		{"head allowed by get", "HEAD", gh, "/repos/o/r/pulls", true},
		{"head denied by get deny", "HEAD", gh, "/users/blocked/x", false},
		{"options not allowed by get", "OPTIONS", gh, "/repos/o/r/pulls", false},

		// A format suffix cannot dodge a deny rule.
		{"deny with format suffix", "POST", gh, "/app/installations/1/access_tokens.json", false},
		{"deny with format suffix mid path", "GET", gh, "/users/blocked.json/x", false},
		{"deny with custom method suffix", "POST", gh, "/app/installations/1/access_tokens:create", false},
		{"allow ignores suffix", "GET", gh, "/repos/o/r/pulls.json", false},

		{"empty method", "", gh, "/repos/o/r/pulls", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Match(Request{Method: tt.method, Host: tt.host, Path: tt.path}, allow, deny)
			if d.Allowed != tt.want {
				t.Fatalf("Match(%s %s %s) = %+v, want allowed=%v", tt.method, tt.host, tt.path, d, tt.want)
			}
			if d.Reason == "" {
				t.Fatal("empty reason")
			}
		})
	}
}

func TestMatchReasons(t *testing.T) {
	allow := []Rule{r("a.example", "*", "/**")}
	deny := []Rule{r("a.example", "POST", "/tokens")}
	tests := []struct {
		path, method, reason string
	}{
		{"/x?secret=s3cr3t", "GET", "allow rule 0 matched"},
		{"/tokens?secret=s3cr3t", "POST", "deny rule 0 matched"},
		{"/x/../tokens?secret=s3cr3t", "POST", "request path refused: dot segment"},
	}
	for _, tt := range tests {
		d := Match(Request{Method: tt.method, Host: "a.example", Path: tt.path}, allow, deny)
		if !strings.HasPrefix(d.Reason, tt.reason) {
			t.Errorf("%s: reason %q, want prefix %q", tt.path, d.Reason, tt.reason)
		}
		if strings.Contains(d.Reason, "s3cr3t") {
			t.Errorf("%s: reason leaks the query: %q", tt.path, d.Reason)
		}
	}
	if d := Match(Request{Method: "GET", Host: "b.example", Path: "/"}, allow, deny); d.Reason != "no allow rule matched" {
		t.Errorf("reason %q", d.Reason)
	}
}

// TestEncodedSlash: with EncodedSlash, as on the rest-json rows of the sigv4
// host table, a %2F inside one segment passes and the segment matches as
// one, so "*" covers all of it; without it, D16 refuses every encoded "/".
func TestEncodedSlash(t *testing.T) {
	const host = "bedrock-runtime.us-east-1.amazonaws.com"
	arn := "arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aapplication-inference-profile%2Fabc123"
	allow := []Rule{r(host, "*", "/**")}
	deny := []Rule{r(host, "*", "/model/*/invoke-with-bidirectional-stream")}
	for _, tt := range []struct {
		path    string
		allowed bool
	}{
		{"/model/" + arn + "/converse", true},
		{"/model/" + arn + "/invoke-with-bidirectional-stream", false},
		{"/model/a%2fb/converse", true},
		{"/model/%2Fabc/converse", false},
		{"/model/abc%2F/converse", false},
		{"/model/a%2F%2Fb/converse", false},
		{"/model/a%2F..%2Fb/converse", false},
		{"/model/a%2F.%2Fb/converse", false},
		{"/model/a%2F%2E%2Fb/converse", false},
		{"/model/a%5Cb/converse", false},
		{"/model/a%252Fb/converse", false},
	} {
		d := Match(Request{Method: "POST", Host: host, Path: tt.path, EncodedSlash: true}, allow, deny)
		if d.Allowed != tt.allowed {
			t.Errorf("%s: %+v, want allowed %v", tt.path, d, tt.allowed)
		}
	}
	if d := Match(Request{Method: "POST", Host: host, Path: "/model/" + arn + "/converse"}, allow, deny); d.Allowed {
		t.Fatalf("an encoded / without EncodedSlash: %+v", d)
	}
	segs, err := pathSegments("/model/"+arn+"/converse", true)
	if err != nil || len(segs) != 3 || segs[1] != "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123" {
		t.Fatalf("segments %q, %v", segs, err)
	}
}

// TestEncodedURLSegment verifies that EncodedURLSegment (alongside EncodedSlash)
// permits percent-encoded http:// and https:// URL path segments (such as
// Google Search Console {siteUrl} and {feedpath}) while continuing to refuse
// dot segments, double slashes after the scheme, and non-URL empty segments.
func TestEncodedURLSegment(t *testing.T) {
	const host = "searchconsole.googleapis.com"
	allow := []Rule{
		r(host, "GET", "/webmasters/v3/sites/**"),
		r(host, "POST", "/webmasters/v3/sites/*/searchAnalytics/query"),
	}
	ask := []Rule{
		r(host, "PUT,DELETE", "/webmasters/v3/sites/*"),
		r(host, "PUT,DELETE", "/webmasters/v3/sites/*/sitemaps/*"),
	}
	site := "https%3A%2F%2Fexample.com%2F"
	sitemap := "https%3A%2F%2Fexample.com%2Fsitemap.xml"
	for _, tt := range []struct {
		method  string
		path    string
		allowed bool
		askRule bool
	}{
		{"GET", "/webmasters/v3/sites/" + site + "/sitemaps", true, false},
		{"POST", "/webmasters/v3/sites/" + site + "/searchAnalytics/query", true, false},
		{"POST", "/webmasters/v3/sites/http%3A%2F%2Fexample.com%2Fsub%2F/searchAnalytics/query", true, false},
		{"POST", "/webmasters/v3/sites/sc-domain%3Aexample.com/searchAnalytics/query", true, false},
		{"PUT", "/webmasters/v3/sites/" + site, true, true},
		{"DELETE", "/webmasters/v3/sites/" + site, true, true},
		{"PUT", "/webmasters/v3/sites/" + site + "/sitemaps/" + sitemap, true, true},
		{"DELETE", "/webmasters/v3/sites/" + site + "/sitemaps/" + sitemap, true, true},
		// Traversal, double slashes after scheme, double trailing slash, and non-http URLs stay refused.
		{"GET", "/webmasters/v3/sites/https%3A%2F%2Fexample.com%2F..%2Fadmin/sitemaps", false, false},
		{"GET", "/webmasters/v3/sites/https%3A%2F%2Fexample.com%2F.%2Fadmin/sitemaps", false, false},
		{"GET", "/webmasters/v3/sites/https%3A%2F%2Fexample.com%2F%2Ffoo/sitemaps", false, false},
		{"GET", "/webmasters/v3/sites/https%3A%2F%2Fexample.com%2F%2F/sitemaps", false, false},
		{"GET", "/webmasters/v3/sites/https%3A%2F%2F/sitemaps", false, false},
		{"GET", "/webmasters/v3/sites/ftp%3A%2F%2Fexample.com%2F/sitemaps", false, false},
		{"GET", "/webmasters/v3/sites/%2Fexample.com/sitemaps", false, false},
		{"GET", "/webmasters/v3/sites/example.com%2F/sitemaps", false, false},
	} {
		d := MatchWithAsk(Request{Method: tt.method, Host: host, Path: tt.path, EncodedSlash: true, EncodedURLSegment: true}, allow, ask, nil)
		if d.Allowed != tt.allowed || d.AskRule != tt.askRule {
			t.Errorf("%s %s = (allowed=%v, ask=%v, reason=%q), want (allowed=%v, ask=%v)", tt.method, tt.path, d.Allowed, d.AskRule, d.Reason, tt.allowed, tt.askRule)
		}
	}
	// Without EncodedURLSegment, EncodedSlash alone still refuses https%3A%2F%2Fexample.com%2F.
	if d := Match(Request{Method: "POST", Host: host, Path: "/webmasters/v3/sites/" + site + "/searchAnalytics/query", EncodedSlash: true}, allow, nil); d.Allowed {
		t.Fatalf("EncodedSlash without EncodedURLSegment should refuse encoded URL segment: %+v", d)
	}
}

// TestEncodedSlashDeny: with EncodedSlash a deny rule matches the path either
// way, with a %2F kept inside its segment or read as a "/", so a server that
// decodes it before routing cannot step around the rule; an allow rule reads
// it only inside its segment.
func TestEncodedSlashDeny(t *testing.T) {
	const host = "api.cloudflare.com"
	allow := []Rule{r(host, "*", "/client/v4/**"), r("narrow.example", "*", "/kv/*")}
	deny := []Rule{r(host, "POST", "/client/v4/user/tokens"), r(host, "*", "/client/v4/accounts/*/members/**")}
	for _, tt := range []struct {
		host, path string
		allowed    bool
	}{
		{host, "/client/v4/user%2Ftokens", false},
		{host, "/client/v4%2Fuser/tokens", false},
		{host, "/client/v4/accounts/a%2Fmembers/m", false},
		{host, "/client/v4/accounts/a/storage/kv/namespaces/n/values/user%2Ftokens", true},
		{"narrow.example", "/kv/a%2Fb", true},
		{"narrow.example", "/kv%2Fa/b", false},
	} {
		d := Match(Request{Method: "POST", Host: tt.host, Path: tt.path, EncodedSlash: true}, allow, deny)
		if d.Allowed != tt.allowed {
			t.Errorf("%s%s: %+v, want allowed %v", tt.host, tt.path, d, tt.allowed)
		}
	}
}

func TestMatchInvalidRulesFailClosed(t *testing.T) {
	good := []Rule{r("a.example", "*", "/**")}
	bad := []Rule{r("A.example", "GET", "/x")}
	req := Request{Method: "GET", Host: "a.example", Path: "/y"}
	if d := Match(req, good, bad); d.Allowed {
		t.Fatalf("invalid deny rule must deny: %+v", d)
	}
	if d := Match(req, append(good, bad...), nil); d.Allowed {
		t.Fatalf("invalid allow rule must deny: %+v", d)
	}
	if d := Match(req, nil, nil); d.Allowed {
		t.Fatal("no rules must deny")
	}
}

func TestCanonicalHost(t *testing.T) {
	tests := []struct{ in, want string }{
		{"api.github.com", "api.github.com:443"},
		{"API.GitHub.com:443", "api.github.com:443"},
		{"ghe.example.com:8443", "ghe.example.com:8443"},
		{"10.0.0.1:80", "10.0.0.1:80"},
	}
	for _, tt := range tests {
		got, err := CanonicalHost(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("CanonicalHost(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{"", ":443", "a..b", "a b", "[::1]:443", "a.example:", "a.example:-1", "a_b.example"} {
		if _, err := CanonicalHost(in); err == nil {
			t.Errorf("CanonicalHost(%q) succeeded", in)
		}
	}
}
