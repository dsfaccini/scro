package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// pkt frames payload as a pkt-line.
func pkt(payload string) string { return fmt.Sprintf("%04x%s", len(payload)+4, payload) }

const flush = "0000"

var (
	reportStatus = pkt("unpack ok\n") + pkt("ng refs/heads/main scro: pushing to main needs an approval\n") + flush
	sideBand     = pkt("\x02scro: checking\n") + pkt("\x01"+reportStatus) + flush
	graphQLDeny  = `{"errors":[{"message":"scro: this mutation needs an approval","type":"FORBIDDEN"}]}`
)

const (
	graphQLURL = "https://api.github.com/graphql"
	pushURL    = "https://github.com/o/r.git/git-receive-pack"
	gitResult  = "application/x-git-receive-pack-result"
)

// denyWith answers deny with status 200 and the given content type and body.
func denyWith(contentType, body string) func(w http.ResponseWriter, _ wireRequest) {
	return func(w http.ResponseWriter, _ wireRequest) {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 200, "content_type": contentType, "body": body, "pending_approval": false})
	}
}

func authorizeAt(t *testing.T, method, url string, respond func(w http.ResponseWriter, req wireRequest)) (Decision, error) {
	t.Helper()
	srv, _ := fakeGateProcess(t, respond)
	r := sampleRequest([]byte("x"))
	r.Method, r.URL = method, url
	return New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), r)
}

func TestDeny200Shapes(t *testing.T) {
	for name, tc := range map[string]struct{ url, contentType, body string }{
		"graphql errors":         {graphQLURL, "application/json", graphQLDeny},
		"git report-status":      {pushURL, gitResult, reportStatus},
		"git side-band-64k":      {pushURL, gitResult, sideBand},
		"git two refs":           {pushURL, gitResult, pkt("unpack ok") + pkt("ng refs/heads/a no") + pkt("ng refs/heads/b no") + flush},
		"git band 1 split":       {pushURL, gitResult, pkt("\x01"+reportStatus[:7]) + pkt("\x01"+reportStatus[7:]) + flush},
		"graphql error location": {graphQLURL, "application/json", `{"errors":[{"message":"no","locations":[{"line":1,"column":2}]},{"message":"again"}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := authorizeAt(t, "POST", tc.url, denyWith(tc.contentType, tc.body))
			if err != nil || d.Allow || d.Status != 200 || d.ContentType != tc.contentType || string(d.Body) != tc.body {
				t.Fatalf("Authorize = %+v, %v; want the deny relayed", d, err)
			}
		})
	}
}

func TestDeny200Violations(t *testing.T) {
	cases := map[string]struct{ method, url, contentType, body string }{
		"REST route":             {"POST", "https://api.github.com/repos/o/r/issues", "application/json", graphQLDeny},
		"graphql GET":            {"GET", graphQLURL, "application/json", graphQLDeny},
		"graphql path prefix":    {"POST", "https://api.github.com/graphql/x", "application/json", graphQLDeny},
		"graphql content type":   {"POST", graphQLURL, "application/json; charset=utf-8", graphQLDeny},
		"graphql data key":       {"POST", graphQLURL, "application/json", `{"data":null,"errors":[{"message":"no"}]}`},
		"graphql empty errors":   {"POST", graphQLURL, "application/json", `{"errors":[]}`},
		"graphql duplicate key":  {"POST", graphQLURL, "application/json", `{"errors":[{"message":"no","message":"yes"}]}`},
		"graphql number message": {"POST", graphQLURL, "application/json", `{"errors":[{"message":1}]}`},
		"graphql null message":   {"POST", graphQLURL, "application/json", `{"errors":[{"message":null}]}`},
		"graphql no message":     {"POST", graphQLURL, "application/json", `{"errors":[{"type":"FORBIDDEN"}]}`},
		"graphql null error":     {"POST", graphQLURL, "application/json", `{"errors":[null]}`},
		"graphql not json":       {"POST", graphQLURL, "application/json", `scro says no`},
		"git content type":       {"POST", pushURL, "text/plain", reportStatus},
		"git upload-pack":        {"POST", "https://github.com/o/r.git/git-upload-pack", gitResult, reportStatus},
		"git ok line":            {"POST", pushURL, gitResult, pkt("unpack ok\n") + pkt("ok refs/heads/a\n") + pkt("ng refs/heads/b no\n") + flush},
		"git no unpack ok":       {"POST", pushURL, gitResult, pkt("ng refs/heads/b no\n") + flush},
		"git unpack error":       {"POST", pushURL, gitResult, pkt("unpack index-pack failed\n") + pkt("ng refs/heads/b no\n") + flush},
		"git no ng line":         {"POST", pushURL, gitResult, pkt("unpack ok\n") + flush},
		"git ng without reason":  {"POST", pushURL, gitResult, pkt("unpack ok\n") + pkt("ng refs/heads/b\n") + flush},
		"git no flush":           {"POST", pushURL, gitResult, pkt("unpack ok\n") + pkt("ng refs/heads/b no\n")},
		"git bytes after flush":  {"POST", pushURL, gitResult, reportStatus + "x"},
		"git short packet":       {"POST", pushURL, gitResult, pkt("unpack ok\n")[:6] + flush},
		"git bad length":         {"POST", pushURL, gitResult, "zzzzunpack ok" + flush},
		"git delim packet":       {"POST", pushURL, gitResult, pkt("unpack ok\n") + "0001" + pkt("ng refs/heads/b no\n") + flush},
		"git band 3":             {"POST", pushURL, gitResult, pkt("\x03scro: fatal\n") + pkt("\x01"+reportStatus) + flush},
		"git band 1 no flush":    {"POST", pushURL, gitResult, pkt("\x01"+strings.TrimSuffix(reportStatus, flush)) + flush},
		"git side-band ok line":  {"POST", pushURL, gitResult, pkt("\x01"+pkt("unpack ok")+pkt("ok refs/heads/a")+flush) + flush},
		"git over 64 KiB":        {"POST", pushURL, gitResult, strings.Repeat(pkt("\x02"+strings.Repeat("p", 1000)), 70) + pkt("\x01"+reportStatus) + flush},
		"git PUT":                {"PUT", pushURL, gitResult, reportStatus},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			d, err := authorizeAt(t, tc.method, tc.url, denyWith(tc.contentType, tc.body))
			if err == nil {
				t.Fatalf("Authorize = %+v, nil; want error", d)
			}
		})
	}
}
