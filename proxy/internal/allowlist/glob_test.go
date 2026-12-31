package allowlist

import (
	"strings"
	"testing"
)

func TestSegmentGlobs(t *testing.T) {
	const npm = "registry.npmjs.org"
	allow := []Rule{
		r(npm, "PUT", "/wait-for-git*"),
		r(npm, "POST", "/-/package/wait-for-git*/trust"),
		r(npm, "GET", "/@scope/*"),
		r(npm, "GET", "/files/*.tgz"),
		r(npm, "GET", "/pre*post"),
		r(npm, "GET", "/multi/a*b*c"),
		r(npm, "GET", "/tree*/**"),
	}
	deny := []Rule{
		r(npm, "PUT", "/wait-for-github-secret*"),
		r(npm, "GET", "/files/*-private.tgz"),
		r(npm, "GET", "/tree-*/to*en"),
	}
	for _, tt := range []struct {
		name, method, path string
		want               bool
	}{
		{"prefix", "PUT", "/wait-for-github", true},
		{"prefix, zero characters", "PUT", "/wait-for-git", true},
		{"prefix, any case", "PUT", "/Wait-For-GitHub", true},
		{"prefix, trailing slash", "PUT", "/wait-for-github/", true},
		{"prefix, shorter", "PUT", "/wait-for-gi", false},
		{"prefix, not at the start", "PUT", "/x-wait-for-git", false},
		{"prefix, deeper path", "PUT", "/wait-for-github/latest", false},
		{"prefix, another method", "DELETE", "/wait-for-github", false},
		{"prefix, mid-path", "POST", "/-/package/wait-for-github/trust", true},
		{"prefix, mid-path, two segments", "POST", "/-/package/wait-for-git/hub/trust", false},
		{"prefix, mid-path, another end", "POST", "/-/package/wait-for-github/access", false},
		{"scope", "GET", "/@scope/pkg", true},
		{"scope alone", "GET", "/@scope", false},
		{"another scope", "GET", "/@scope2/pkg", false},
		{"scope with an encoded slash", "GET", "/@scope%2fpkg", false},
		{"scope with an encoded @", "GET", "/%40scope/pkg", true},
		{"suffix", "GET", "/files/pkg-1.0.0.tgz", true},
		{"suffix, zero characters", "GET", "/files/.tgz", true},
		{"suffix, text after it", "GET", "/files/pkg.tgz.sig", false},
		{"inner", "GET", "/pre-and-post", true},
		{"inner, zero characters", "GET", "/prepost", true},
		{"inner, no overlap of its ends", "GET", "/prepos", false},
		{"inner, two segments", "GET", "/pre/post", false},
		{"several", "GET", "/multi/a1b2c", true},
		{"several, repeated parts", "GET", "/multi/abcbc", true},
		{"several, out of order", "GET", "/multi/acb", false},
		{"with a final **", "GET", "/treehouse/a/b", true},
		{"with a final **, zero segments", "GET", "/tree", true},
		{"an allow glob takes no suffix", "GET", "/pre-post.json", false},

		{"encoded slash", "PUT", "/wait-for-git%2fx", false},
		{"encoded slash, uppercase", "PUT", "/wait-for-git%2Fx", false},
		{"encoded backslash", "PUT", "/wait-for-git%5cx", false},
		{"encoded backslash, uppercase", "PUT", "/wait-for-git%5Cx", false},
		{"raw backslash", "PUT", `/wait-for-git\x`, false},
		{"double-encoded slash", "PUT", "/wait-for-git%252fx", false},
		{"double-encoded backslash", "PUT", "/wait-for-git%255cx", false},
		{"encoded null", "PUT", "/wait-for-git%00", false},
		{"raw null", "PUT", "/wait-for-git\x00", false},
		{"dotdot", "PUT", "/wait-for-git/../x", false},
		{"dotdot back to the glob", "PUT", "/x/../wait-for-github", false},
		{"dot", "PUT", "/./wait-for-github", false},
		{"encoded dotdot", "PUT", "/wait-for-git/%2e%2e", false},
		{"encoded dotdot after an encoded slash", "PUT", "/wait-for-git%2f%2e%2e%2fx", false},
		{"overlong slash", "PUT", "/wait-for-git%c0%afx", true}, // Two bytes that are no "/" in UTF-8.
		{"raw semicolon", "PUT", "/wait-for-git;x", false},
		{"truncated encoding", "PUT", "/wait-for-git%2", false},

		{"deny over a wider allow", "PUT", "/wait-for-github-secret-x", false},
		{"deny, zero characters", "PUT", "/wait-for-github-secret", false},
		{"deny, any case", "PUT", "/WAIT-FOR-GITHUB-SECRET", false},
		{"deny, encoded letter", "PUT", "/wait-for-github-s%65cret", false},
		{"deny leaves its sibling", "PUT", "/wait-for-github-secre", true},
		{"deny suffix", "GET", "/files/a-private.tgz", false},
		{"deny inner", "GET", "/tree-1/token", false},
		{"deny inner, .suffix", "GET", "/tree-1/token.json", false},
		{"deny inner, :suffix", "GET", "/tree-1/token:mint", false},
		{"deny inner, other text after it", "GET", "/tree-1/tokens", true},
		{"deny inner, U+212A for k", "GET", "/tree-1/to%E2%84%AAen", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if d := Match(Request{Method: tt.method, Host: npm, Path: tt.path}, allow, deny); d.Allowed != tt.want {
				t.Fatalf("%s %s: %+v, want allowed %v", tt.method, tt.path, d, tt.want)
			}
		})
	}
}

func TestSegmentGlobPrecedence(t *testing.T) {
	allow := []Rule{r("a.example", "*", "/app-*")}
	ask := []Rule{r("a.example", "*", "/app-b*")}
	deny := []Rule{r("a.example", "*", "/app-ba*")}
	for _, tt := range []struct {
		path               string
		allowed, ask, deny bool
	}{
		{"/app-a", true, false, false},
		{"/app-b", true, true, false},
		{"/app-ba", false, false, true},
		{"/other", false, false, false},
	} {
		d := MatchWithAsk(Request{Method: "GET", Host: "a.example", Path: tt.path}, allow, ask, deny)
		if d.Allowed != tt.allowed || d.AskRule != tt.ask || d.DenyRule != tt.deny {
			t.Errorf("%s: %+v", tt.path, d)
		}
	}
}

// TestSegmentGlobEncodedSlash: where a %2F passes inside a segment, the "*" of
// an allow glob never takes it and the "*" of a deny or ask glob does.
func TestSegmentGlobEncodedSlash(t *testing.T) {
	const host = "api.cloudflare.com"
	all := []Rule{r(host, "*", "/**")}
	glob := []Rule{r(host, "*", "/kv/app-*")}
	inner := []Rule{r(host, "*", "/kv/app*end")}
	for _, tt := range []struct {
		name              string
		host              string
		path              string
		allow, ask, deny  []Rule
		encodedURLSegment bool
		allowed, askRule  bool
	}{
		{"allow, plain", host, "/kv/app-x", glob, nil, nil, false, true, false},
		{"allow, encoded slash", host, "/kv/app-x%2Fy", glob, nil, nil, false, false, false},
		{"allow, lowercase encoded slash", host, "/kv/app-x%2fy", glob, nil, nil, false, false, false},
		{"allow inner, encoded slash", host, "/kv/app%2Fend", inner, nil, nil, false, false, false},
		{"allow whole star, encoded slash", host, "/kv/app-x%2Fy", []Rule{r(host, "*", "/kv/*")}, nil, nil, false, true, false},
		{"allow npm scope prefix, plain", "registry.npmjs.org", "/@scope-pkg", []Rule{r("registry.npmjs.org", "*", "/@scope*")}, nil, nil, false, true, false},
		{"allow npm scope prefix, encoded slash", "registry.npmjs.org", "/@scope%2fpkg", []Rule{r("registry.npmjs.org", "*", "/@scope*")}, nil, nil, false, false, false},
		{"deny, encoded slash", host, "/kv/app-x%2Fy", all, nil, glob, false, false, false},
		{"deny, lowercase encoded slash", host, "/kv/app-x%2fy", all, nil, glob, false, false, false},
		{"deny, encoded slash read as a separator", host, "/kv%2Fapp-x", all, nil, glob, false, false, false},
		{"deny, lowercase encoded slash read as a separator", host, "/kv%2fapp-x", all, nil, glob, false, false, false},
		{"deny inner, encoded slash", host, "/kv/app%2Fend", all, nil, inner, false, false, false},
		{"ask, encoded slash", host, "/kv/app-x%2Fy", all, glob, nil, false, true, true},
		{"ask, lowercase encoded slash", host, "/kv/app-x%2fy", all, glob, nil, false, true, true},
		{"refused encoded backslash with EncodedSlash", host, "/kv/app-x%5cy", all, nil, nil, false, false, false},
		{"refused encoded null with EncodedSlash", host, "/kv/app-x%00y", all, nil, nil, false, false, false},
		{"refused dotdot inside encoded slash", host, "/kv/app-x%2f..%2fy", all, nil, nil, false, false, false},
		{"refused dot inside encoded slash", host, "/kv/app-x%2f.%2fy", all, nil, nil, false, false, false},
		{"allow glob with EncodedURLSegment refuses encoded URL", "searchconsole.googleapis.com", "/webmasters/v3/sites/https%3A%2F%2Fexample.com%2F", []Rule{r("searchconsole.googleapis.com", "GET", "/webmasters/v3/sites/https*")}, nil, nil, true, false, false},
		{"deny glob with EncodedURLSegment matches encoded URL", "searchconsole.googleapis.com", "/webmasters/v3/sites/https%3A%2F%2Fexample.com%2F", []Rule{r("searchconsole.googleapis.com", "GET", "/webmasters/v3/sites/*")}, nil, []Rule{r("searchconsole.googleapis.com", "GET", "/webmasters/v3/sites/https*")}, true, false, false},
		{"ask glob with EncodedURLSegment matches encoded URL", "searchconsole.googleapis.com", "/webmasters/v3/sites/https%3A%2F%2Fexample.com%2F", []Rule{r("searchconsole.googleapis.com", "GET", "/webmasters/v3/sites/*")}, []Rule{r("searchconsole.googleapis.com", "GET", "/webmasters/v3/sites/https*")}, nil, true, true, true},
	} {
		d := MatchWithAsk(Request{Method: "GET", Host: tt.host, Path: tt.path, EncodedSlash: true, EncodedURLSegment: tt.encodedURLSegment}, tt.allow, tt.ask, tt.deny)
		if d.Allowed != tt.allowed || d.AskRule != tt.askRule {
			t.Errorf("%s: %+v, want allowed %v, ask %v", tt.name, d, tt.allowed, tt.askRule)
		}
	}
}

// slowGlob is globMatches by its definition, in exponential time.
func slowGlob(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	if pattern[0] == '*' {
		return slowGlob(pattern[1:], s) || s != "" && slowGlob(pattern, s[1:])
	}
	return s != "" && s[0] == pattern[0] && slowGlob(pattern[1:], s[1:])
}

// TestGlobMatchesDefinition checks every pattern of up to 5 characters and
// every text of up to 6 against slowGlob.
func TestGlobMatchesDefinition(t *testing.T) {
	words := func(alphabet string, n int) []string {
		out, level := []string{""}, []string{""}
		for range n {
			var next []string
			for _, w := range level {
				for _, c := range alphabet {
					next = append(next, w+string(c))
				}
			}
			out, level = append(out, next...), next
		}
		return out
	}
	texts := words("ab", 6)
	for _, p := range words("ab*", 5) {
		for _, s := range texts {
			if got, want := globMatches(p, s), slowGlob(p, s); got != want {
				t.Fatalf("globMatches(%q, %q) = %v, want %v", p, s, got, want)
			}
		}
	}
}

// TestSegmentGlobStress: a matcher that backtracks never finishes these.
func TestSegmentGlobStress(t *testing.T) {
	long := strings.Repeat("a", 1<<16)
	for _, p := range []string{
		"/" + strings.Repeat("a*", 2000) + "b",
		"/" + strings.Repeat("*a", 2000) + "*b",
		"/*" + strings.Repeat("a", 2000) + "b*" + strings.Repeat("a", 2000) + "b*",
	} {
		rules := []Rule{r("a.example", "*", p)}
		if d := Match(Request{Method: "GET", Host: "a.example", Path: "/" + long}, rules, nil); d.Allowed {
			t.Errorf("allow: %+v", d.Allowed)
		}
		if d := Match(Request{Method: "GET", Host: "a.example", Path: "/" + long}, []Rule{r("a.example", "*", "/**")}, rules); !d.Allowed {
			t.Errorf("deny matched")
		}
		if d := Match(Request{Method: "GET", Host: "a.example", Path: "/" + long + "b"}, rules, nil); d.Allowed == strings.HasPrefix(p, "/*"+strings.Repeat("a", 2000)) {
			t.Errorf("allowed %v", d.Allowed)
		}
	}
}
