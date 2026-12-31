package gate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/requests"
)

func TestCheckCloudflareDeny(t *testing.T) {
	const apr = "apr_0123456789abcdef"
	ok := func(status int, body []byte) Decision {
		return Decision{Status: status, ContentType: "application/json", Body: body}
	}
	deny := func(msg string, notes ...string) []byte {
		return cloudflare.ErrorBody(cloudflare.CodeDenied, msg, "", notes...)
	}
	for name, d := range map[string]Decision{
		"policy deny": ok(403, deny("scro: denied <x> & y")),
		"with a note": ok(403, deny("scro: denied", "scro: propose a policy change")),
		"ask":         ok(403, cloudflare.ErrorBody(cloudflare.CodeApprovalPending, "scro: waiting (approval "+apr+")", apr, "scro: approve at https://gate.example/approvals/"+apr)),
		"bad request": ok(400, deny("scro: denied: the gate cloudflare does not know this route")),
	} {
		if err := checkCloudflareDeny(d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, d := range map[string]Decision{
		"429":             ok(429, deny("scro: x")),
		"5xx":             ok(503, deny("scro: x")),
		"200":             ok(200, deny("scro: x")),
		"content type":    {Status: 403, ContentType: "text/plain", Body: deny("scro: x")},
		"ask no meta":     ok(403, cloudflare.ErrorBody(cloudflare.CodeApprovalPending, "scro: x", "")),
		"ask bad id":      ok(403, cloudflare.ErrorBody(cloudflare.CodeApprovalPending, "scro: x", "apr_x")),
		"meta on deny":    ok(403, cloudflare.ErrorBody(cloudflare.CodeDenied, "scro: x", apr)),
		"other code":      ok(403, cloudflare.ErrorBody(10000, "scro: x", "")),
		"note code":       ok(403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"}],"messages":[{"code":10000,"message":"scro: y"}],"result":null}`)),
		"note meta":       ok(403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"}],"messages":[{"code":9403,"message":"scro: y","meta":{"approval":"`+apr+`"}}],"result":null}`)),
		"note no prefix":  ok(403, deny("scro: x", "approve at …")),
		"no scro prefix":  ok(403, deny("denied")),
		"control char":    ok(403, deny("scro: a\tb")),
		"too long":        ok(403, deny("scro: "+strings.Repeat("x", maxAWSDenyMessage))),
		"two errors":      ok(403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"},{"code":9403,"message":"scro: y"}],"messages":[],"result":null}`)),
		"no errors":       ok(403, []byte(`{"success":false,"errors":[],"messages":[],"result":null}`)),
		"success true":    ok(403, []byte(`{"success":true,"errors":[{"code":9403,"message":"scro: x"}],"messages":[],"result":null}`)),
		"result set":      ok(403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"}],"messages":[],"result":{}}`)),
		"messages absent": ok(403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"}],"result":null}`)),
		"messages null":   ok(403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"}],"messages":null,"result":null}`)),
		"extra member":    ok(403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"}],"messages":[],"result":null,"x":1}`)),
		"extra in error":  ok(403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x","documentation_url":"https://x"}],"messages":[],"result":null}`)),
		"key case":        ok(403, []byte(`{"success":false,"errors":[{"code":9403,"Message":"scro: x"}],"messages":[],"result":null}`)),
		"duplicate key":   ok(403, []byte(`{"success":false,"success":false,"errors":[{"code":9403,"message":"scro: x"}],"messages":[],"result":null}`)),
		"two objects":     ok(403, append(deny("scro: x"), deny("scro: x")...)),
	} {
		if err := checkCloudflareDeny(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const cloudflareDeniesPath = "../../docs/testdata/cloudflare_denies.json"

// TestCloudflareDenyVectors runs docs/testdata/cloudflare_denies.json, which
// internal/proxy TestCloudflareVectors writes: each accepted deny passes and
// each refused one fails.
func TestCloudflareDenyVectors(t *testing.T) {
	raw, err := os.ReadFile(cloudflareDeniesPath)
	if err != nil {
		t.Fatal(err)
	}
	type vector struct {
		Name        string `json:"name"`
		Status      int    `json:"status"`
		ContentType string `json:"content_type"`
		Body        string `json:"body"`
	}
	var f struct {
		Accepted []vector `json:"accepted"`
		Refused  []vector `json:"refused"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Accepted) == 0 || len(f.Refused) == 0 {
		t.Fatalf("%s: %v", cloudflareDeniesPath, err)
	}
	for _, c := range f.Accepted {
		if err := checkCloudflareDeny(Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err != nil {
			t.Errorf("accepted %s: %v", c.Name, err)
		}
	}
	for _, c := range f.Refused {
		if err := checkCloudflareDeny(Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err == nil {
			t.Errorf("refused %s: accepted", c.Name)
		}
	}
}

// TestCloudflareAuthorize: a call of the gate cloudflare takes only a deny in
// Cloudflare's envelope, and its request record keeps the preview session's
// token by name, with the value redacted, while the call sends it whole.
func TestCloudflareAuthorize(t *testing.T) {
	const token = "eyJ.preview.token"
	var answer string
	srv, calls := fakeGateProcess(t, func(w http.ResponseWriter, _ wireRequest) { io.WriteString(w, answer) })
	table := requests.New(nil, 0)
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, table)
	r := sampleRequest(nil)
	r.Gate, r.URL = cloudflare.Gate, "https://api.cloudflare.com/client/v4/accounts/a/workers/scripts/w/edge-preview"
	r.Headers = map[string]string{"cf-preview-upload-config-token": token, "content-type": "multipart/form-data"}
	body, _ := json.Marshal(string(cloudflare.ErrorBody(cloudflare.CodeDenied, "scro: denied", "")))
	answer = `{"decision":"deny","status":403,"content_type":"application/json","body":` + string(body) + `,"pending_approval":false}`
	if d, err := c.Authorize(context.Background(), r); err != nil || d.Status != 403 {
		t.Fatalf("an envelope deny: %+v %v", d, err)
	}
	if (*calls)[0].body.Headers["cf-preview-upload-config-token"] != token {
		t.Fatal("the authorize call lost the declared header")
	}
	e, ok := table.Lookup(r.RequestID)
	if !ok || e.Headers["cf-preview-upload-config-token"] != "[scro:redacted]" || e.Headers["content-type"] != "multipart/form-data" || r.Headers["cf-preview-upload-config-token"] != token {
		t.Fatalf("record headers %v", e.Headers)
	}
	r.RequestID = "req_2"
	answer = `{"decision":"deny","status":403,"content_type":"application/json","body":"{\"message\":\"scro: denied\"}","pending_approval":false}`
	if _, err := c.Authorize(context.Background(), r); err == nil {
		t.Fatal("a deny outside Cloudflare's envelope passed")
	}
}

// TestNPMAuthorizeRedactsOTP: a route-gate call on registry.npmjs.org sends
// npm-otp whole to the gate (so it stays in request_hash) while keeping its
// value redacted in the request record and preserving npm-auth-type.
func TestNPMAuthorizeRedactsOTP(t *testing.T) {
	const otp = "123456"
	srv, calls := fakeGateProcess(t, func(w http.ResponseWriter, _ wireRequest) {
		io.WriteString(w, `{"decision":"deny","status":403,"content_type":"application/json","body":"{\"message\":\"scro: waiting\"}","pending_approval":true}`)
	})
	table := requests.New(nil, 0)
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, table)
	r := sampleRequest(nil)
	r.Gate, r.URL = "route", "https://registry.npmjs.org/@acme%2fweb"
	r.Headers = map[string]string{"npm-otp": otp, "npm-auth-type": "web", "content-type": "application/json"}
	if d, err := c.Authorize(context.Background(), r); err != nil || d.Status != 403 {
		t.Fatalf("npm route deny: %+v %v", d, err)
	}
	if (*calls)[0].body.Headers["npm-otp"] != otp {
		t.Fatal("the authorize call lost npm-otp")
	}
	e, ok := table.Lookup(r.RequestID)
	if !ok || e.Headers["npm-otp"] != "[scro:redacted]" || e.Headers["npm-auth-type"] != "web" || e.Headers["content-type"] != "application/json" || r.Headers["npm-otp"] != otp {
		t.Fatalf("record headers %v", e.Headers)
	}
}
