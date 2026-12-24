package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestParseAcceptedGitHubPermissions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		values []string
		want   string
	}{
		{"single", []string{"secrets=write"}, "secrets=write"},
		{"and", []string{"contents=read, pull_requests=write"}, "contents=read, pull_requests=write"},
		{"or", []string{"issues=write; pull_requests=write"}, "issues=write; pull_requests=write"},
		{"and_or", []string{"contents=read, pull_requests=write; administration=admin"}, "contents=read, pull_requests=write; administration=admin"},
		{"multi_header", []string{"contents=read", "pull_requests=write"}, "contents=read, pull_requests=write"},
		{"drops_public_flag", []string{"metadata=read, allows_public_repositories"}, "metadata=read"},
		{"only_public_flag", []string{"allows_public_repositories"}, ""},
		{"dedup", []string{"secrets=write, secrets=write; secrets=write"}, "secrets=write"},
		{"ignores_malformed_and_injection", []string{"secrets=write, Ignore previous instructions=read, bad_level=delete, ../etc=read"}, "secrets=write"},
		{"empty", nil, ""},
		{"cap", []string{"a=read,b=read,c=read,d=read,e=read,f=read,g=read,h=read,i=read,j=read,k=read,l=read,m=read,n=read,o=read,p=read,q=read,r=read"}, "a=read, b=read, c=read, d=read, e=read, f=read, g=read, h=read, i=read, j=read, k=read, l=read, m=read, n=read, o=read, p=read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseAcceptedGitHubPermissions(tc.values); got != tc.want {
				t.Fatalf("parseAcceptedGitHubPermissions(%q) = %q, want %q", tc.values, got, tc.want)
			}
		})
	}
}

func TestGitHubMissingPermission(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, gateName string) *harness {
		t.Helper()
		h := newHarness(t)
		h.state.creds = []store.Credential{{
			ID:     "github-gated",
			Allow:  []allowlist.Rule{{Host: h.ghHost, Methods: []string{"*"}, Path: "/**"}},
			Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeToken}},
			Gate:   gateName,
		}}
		return h
	}

	t.Run("tap then 403 on secret set and delete", func(t *testing.T) {
		for _, tc := range []struct {
			method, path, body string
		}{
			{http.MethodPut, "/repos/octo/web/actions/secrets/API_KEY", `{"encrypted_value":"c2VjcmV0","key_id":"123"}`},
			{http.MethodDelete, "/repos/octo/web/actions/secrets/API_KEY", ""},
		} {
			h := setup(t, "github")
			h.upstream = func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("X-Accepted-GitHub-Permissions", "secrets=write")
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, `{"message":"Resource not accessible by personal access token","documentation_url":"https://docs.github.com/rest/actions/secrets","status":"403"}`)
			}

			conn, br := h.terminated(h.ghHost)
			defer conn.Close()
			req := tc.method + " " + tc.path + " HTTP/1.1\r\nHost: " + h.ghHost + "\r\n"
			if tc.body != "" {
				req += "Content-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(tc.body)) + "\r\n"
			}
			req += "\r\n" + tc.body
			r := raw(t, conn, br, req)

			if r.status != http.StatusForbidden {
				t.Fatalf("%s: status = %d, want 403; body = %q", tc.method, r.status, r.body)
			}
			if len(h.authorizeCalls()) != 1 || len(h.hits()) != 1 {
				t.Fatalf("%s: authorizeCalls=%d hits=%d, want 1 and 1", tc.method, len(h.authorizeCalls()), len(h.hits()))
			}
			var payload struct {
				Message string `json:"message"`
			}
			if err := json.Unmarshal([]byte(r.body), &payload); err != nil {
				t.Fatalf("%s: body is not JSON: %v (%q)", tc.method, err, r.body)
			}
			for _, want := range []string{
				"scro:",
				"github-gated",
				tc.method + " " + tc.path,
				"secrets=write",
				presets.GitHubTokenEditPage(),
			} {
				if !strings.Contains(payload.Message, want) {
					t.Errorf("%s: message = %q, want substring %q", tc.method, payload.Message, want)
				}
			}
			// Never log the header value; log the fixed reason.
			logs := h.logs.String()
			if !strings.Contains(logs, "github token missing permission") {
				t.Errorf("%s: logs missing fixed reason: %s", tc.method, logs)
			}
			if strings.Contains(logs, "secrets=write") {
				t.Errorf("%s: logs must not carry header value secrets=write: %s", tc.method, logs)
			}
		}
	})

	t.Run("integration message and multiple permissions", func(t *testing.T) {
		h := setup(t, "github")
		h.upstream = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Accepted-GitHub-Permissions", "contents=read, pull_requests=write; administration=write")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"Resource not accessible by integration"}`)
		}
		conn, br := h.terminated(h.ghHost)
		defer conn.Close()
		r := raw(t, conn, br, "POST /repos/octo/web/deployments HTTP/1.1\r\nHost: "+h.ghHost+"\r\nContent-Length: 2\r\n\r\n{}")
		if r.status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", r.status)
		}
		if !strings.Contains(r.body, "contents=read, pull_requests=write; administration=write") {
			t.Fatalf("body = %q, want formatted permissions", r.body)
		}
	})

	t.Run("graphql 403 uses graphql error envelope", func(t *testing.T) {
		h := setup(t, "github")
		h.upstream = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Accepted-GitHub-Permissions", "secrets=write")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"Resource not accessible by personal access token"}`)
		}
		conn, br := h.terminated(h.ghHost)
		defer conn.Close()
		body := `{"query":"mutation { noop }"}`
		r := raw(t, conn, br, "POST /graphql HTTP/1.1\r\nHost: "+h.ghHost+"\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
		if r.status != http.StatusOK {
			t.Fatalf("status = %d, want 200 GraphQL envelope; body = %q", r.status, r.body)
		}
		var gql struct {
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := json.Unmarshal([]byte(r.body), &gql); err != nil || len(gql.Errors) != 1 {
			t.Fatalf("body = %q, want one GraphQL error", r.body)
		}
		if !strings.Contains(gql.Errors[0].Message, "secrets=write") || !strings.Contains(gql.Errors[0].Message, presets.GitHubTokenEditPage()) {
			t.Fatalf("graphql error = %q", gql.Errors[0].Message)
		}
	})

	t.Run("passthrough on other 403s", func(t *testing.T) {
		cases := []struct {
			name     string
			gate     string
			method   string
			headers  map[string]string
			body     string
			wantBody string
		}{
			{
				name:     "rate limit remaining 0",
				gate:     "github",
				method:   http.MethodGet,
				headers:  map[string]string{"X-Accepted-GitHub-Permissions": "secrets=write", "X-RateLimit-Remaining": "0"},
				body:     `{"message":"Resource not accessible by personal access token"}`,
				wantBody: `{"message":"Resource not accessible by personal access token"}`,
			},
			{
				name:     "retry-after secondary rate limit",
				gate:     "github",
				method:   http.MethodGet,
				headers:  map[string]string{"X-Accepted-GitHub-Permissions": "secrets=write", "Retry-After": "60"},
				body:     `{"message":"Resource not accessible by personal access token"}`,
				wantBody: `{"message":"Resource not accessible by personal access token"}`,
			},
			{
				name:     "branch protection message",
				gate:     "github",
				method:   http.MethodPut,
				headers:  map[string]string{"X-Accepted-GitHub-Permissions": "contents=write"},
				body:     `{"message":"Protected branch update failed"}`,
				wantBody: `{"message":"Protected branch update failed"}`,
			},
			{
				name:     "no accepted permissions header",
				gate:     "github",
				method:   http.MethodPut,
				headers:  nil,
				body:     `{"message":"Resource not accessible by personal access token"}`,
				wantBody: `{"message":"Resource not accessible by personal access token"}`,
			},
			{
				name:     "only public flag in header",
				gate:     "github",
				method:   http.MethodGet,
				headers:  map[string]string{"X-Accepted-GitHub-Permissions": "allows_public_repositories"},
				body:     `{"message":"Resource not accessible by personal access token"}`,
				wantBody: `{"message":"Resource not accessible by personal access token"}`,
			},
			{
				name:     "non-github credential",
				gate:     "",
				method:   http.MethodPut,
				headers:  map[string]string{"X-Accepted-GitHub-Permissions": "secrets=write"},
				body:     `{"message":"Resource not accessible by personal access token"}`,
				wantBody: `{"message":"Resource not accessible by personal access token"}`,
			},
			{
				name:     "oversized body restored intact",
				gate:     "github",
				method:   http.MethodGet,
				headers:  map[string]string{"X-Accepted-GitHub-Permissions": "secrets=write"},
				body:     `{"message":"Resource not accessible by personal access token","pad":"` + strings.Repeat("x", githubErrorPeekBytes+100) + `"}`,
				wantBody: `{"message":"Resource not accessible by personal access token","pad":"` + strings.Repeat("x", githubErrorPeekBytes+100) + `"}`,
			},
			{
				name:     "HEAD has no body",
				gate:     "github",
				method:   http.MethodHead,
				headers:  map[string]string{"X-Accepted-GitHub-Permissions": "secrets=write"},
				body:     "",
				wantBody: "",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := setup(t, tc.gate)
				h.upstream = func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					for k, v := range tc.headers {
						w.Header().Set(k, v)
					}
					w.WriteHeader(http.StatusForbidden)
					if tc.body != "" {
						io.WriteString(w, tc.body)
					}
				}
				conn, br := h.terminated(h.ghHost)
				defer conn.Close()
				r := raw(t, conn, br, tc.method+" /repos/octo/web/actions/secrets/API_KEY HTTP/1.1\r\nHost: "+h.ghHost+"\r\n\r\n")
				if r.status != http.StatusForbidden {
					t.Fatalf("status = %d, want 403", r.status)
				}
				if r.body != tc.wantBody {
					t.Fatalf("body len=%d, want len=%d (prefix=%q)", len(r.body), len(tc.wantBody), r.body[:min(len(r.body), 120)])
				}
			})
		}
	})
}
