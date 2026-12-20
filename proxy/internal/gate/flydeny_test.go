package gate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/requests"
)

const (
	flyGraphQL  = "https://api.fly.io/graphql"
	flyMachines = "https://api.machines.dev/v1/apps/shop/machines/148e/exec"
	flyREST     = "https://api.fly.io/api/v1/builds/depot_builder"
	flyRegistry = "https://registry.fly.io/v2/shop/manifests/deployment-01"
)

func TestCheckFlyDeny(t *testing.T) {
	const apr = "apr_0123456789abcdef"
	gql := Request{Method: "POST", URL: flyGraphQL}
	machines := Request{Method: "POST", URL: flyMachines}
	rest := Request{Method: "POST", URL: flyREST}
	registry := Request{Method: "PUT", URL: flyRegistry}
	ok := func(status int, body []byte) Decision {
		return Decision{Status: status, ContentType: "application/json", Body: body}
	}
	gqlDeny := func(msg string) []byte { return fly.GraphQLErrorBody(fly.CodeDenied, msg, "") }
	restDeny := func(msg string) []byte { return fly.RESTErrorBody(fly.StatusDenied, msg, "") }
	for name, c := range map[string]struct {
		r Request
		d Decision
	}{
		"GraphQL deny":   {gql, ok(200, gqlDeny("scro: denied credential.mint <x> & y"))},
		"GraphQL ask":    {gql, ok(200, fly.GraphQLErrorBody(fly.CodeApprovalPending, "scro: waiting (approval "+apr+")", apr))},
		"Machines deny":  {machines, ok(403, restDeny("scro: denied"))},
		"Machines ask":   {machines, ok(403, fly.RESTErrorBody(fly.StatusApprovalPending, "scro: waiting (approval "+apr+")", apr))},
		"REST deny":      {rest, ok(403, restDeny("scro: remote builders push with the token the agent holds\nbuild with --local-only"))},
		"registry deny":  {registry, ok(403, fly.RegistryErrorBody("scro: denied", ""))},
		"registry ask":   {registry, ok(403, fly.RegistryErrorBody("scro: waiting", apr))},
		"a long message": {machines, ok(403, restDeny("scro: "+strings.Repeat("x", maxAWSDenyMessage-6)))},
	} {
		if err := checkFlyDeny(c.r, c.d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		r Request
		d Decision
	}{
		"GraphQL 403":                {gql, ok(403, gqlDeny("scro: x"))},
		"GraphQL 503":                {gql, ok(503, gqlDeny("scro: x"))},
		"Machines 200":               {machines, ok(200, restDeny("scro: x"))},
		"Machines 400":               {machines, ok(400, restDeny("scro: x"))},
		"Machines 404":               {machines, ok(404, restDeny("scro: x"))},
		"registry 401":               {registry, ok(401, fly.RegistryErrorBody("scro: x", ""))},
		"content type":               {machines, Decision{Status: 403, ContentType: "text/plain", Body: restDeny("scro: x")}},
		"GraphQL ask no approval":    {gql, ok(200, fly.GraphQLErrorBody(fly.CodeApprovalPending, "scro: x", ""))},
		"GraphQL ask bad approval":   {gql, ok(200, fly.GraphQLErrorBody(fly.CodeApprovalPending, "scro: x", "apr_x"))},
		"GraphQL approval on a deny": {gql, ok(200, fly.GraphQLErrorBody(fly.CodeDenied, "scro: x", apr))},
		"GraphQL other code":         {gql, ok(200, fly.GraphQLErrorBody("FORBIDDEN", "scro: x", ""))},
		"GraphQL two errors":         {gql, ok(200, []byte(`{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}},{"message":"scro: y","extensions":{"code":"SCRO_DENIED"}}]}`))},
		"GraphQL data set":           {gql, ok(200, []byte(`{"data":{},"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}}]}`))},
		"GraphQL no extensions":      {gql, ok(200, []byte(`{"data":null,"errors":[{"message":"scro: x"}]}`))},
		"GraphQL shape on Machines":  {machines, ok(403, gqlDeny("scro: x"))},
		"Machines shape on GraphQL":  {gql, ok(200, restDeny("scro: x"))},
		"Machines ask no approval":   {machines, ok(403, fly.RESTErrorBody(fly.StatusApprovalPending, "scro: x", ""))},
		"Machines approval on deny":  {machines, ok(403, fly.RESTErrorBody(fly.StatusDenied, "scro: x", apr))},
		"Machines other status":      {machines, ok(403, fly.RESTErrorBody("forbidden", "scro: x", ""))},
		"Machines extra member":      {machines, ok(403, []byte(`{"error":"scro: x","status":"scro_denied","x":1}`))},
		"Machines key case":          {machines, ok(403, []byte(`{"Error":"scro: x","status":"scro_denied"}`))},
		"Machines duplicate key":     {machines, ok(403, []byte(`{"error":"scro: x","error":"scro: y","status":"scro_denied"}`))},
		"registry other code":        {registry, ok(403, []byte(`{"errors":[{"code":"UNAUTHORIZED","message":"scro: x"}]}`))},
		"registry bad detail":        {registry, ok(403, []byte(`{"errors":[{"code":"DENIED","message":"scro: x","detail":{"approval":"apr_x"}}]}`))},
		"registry detail extra":      {registry, ok(403, []byte(`{"errors":[{"code":"DENIED","message":"scro: x","detail":{"approval":"`+apr+`","x":1}}]}`))},
		"registry REST shape":        {registry, ok(403, restDeny("scro: x"))},
		"no scro prefix":             {machines, ok(403, restDeny("denied"))},
		"control char":               {machines, ok(403, restDeny("scro: a\tb"))},
		"too long":                   {machines, ok(403, restDeny("scro: "+strings.Repeat("x", maxAWSDenyMessage)))},
		"two objects":                {machines, ok(403, append(restDeny("scro: x"), restDeny("scro: x")...))},
	} {
		if err := checkFlyDeny(c.r, c.d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const flyDeniesPath = "../../docs/testdata/fly_denies.json"

// TestFlyDenyVectors runs docs/testdata/fly_denies.json, which internal/proxy
// TestFlyVectors writes: each accepted deny passes and each refused one
// fails, on the route it names.
func TestFlyDenyVectors(t *testing.T) {
	raw, err := os.ReadFile(flyDeniesPath)
	if err != nil {
		t.Fatal(err)
	}
	type vector struct {
		Name        string `json:"name"`
		Method      string `json:"method"`
		URL         string `json:"url"`
		Status      int    `json:"status"`
		ContentType string `json:"content_type"`
		Body        string `json:"body"`
	}
	var f struct {
		Accepted []vector `json:"accepted"`
		Refused  []vector `json:"refused"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Accepted) == 0 || len(f.Refused) == 0 {
		t.Fatalf("%s: %v", flyDeniesPath, err)
	}
	for _, c := range f.Accepted {
		if err := checkFlyDeny(Request{Method: c.Method, URL: c.URL}, Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err != nil {
			t.Errorf("accepted %s: %v", c.Name, err)
		}
	}
	for _, c := range f.Refused {
		if err := checkFlyDeny(Request{Method: c.Method, URL: c.URL}, Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err == nil {
			t.Errorf("refused %s: accepted", c.Name)
		}
	}
}

// TestFlyAuthorize: a call of the gate fly takes only a deny in the shape its
// route's flyctl code prints.
func TestFlyAuthorize(t *testing.T) {
	var answer string
	srv, _ := fakeGateProcess(t, func(w http.ResponseWriter, _ wireRequest) { io.WriteString(w, answer) })
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, requests.New(nil, 0))
	r := sampleRequest(nil)
	r.Gate, r.Method, r.URL = fly.Gate, "POST", flyGraphQL
	wire := func(status int, body []byte) string {
		b, _ := json.Marshal(string(body))
		return `{"decision":"deny","status":` + strconv.Itoa(status) + `,"content_type":"application/json","body":` + string(b) + `,"pending_approval":false}`
	}
	answer = wire(200, fly.GraphQLErrorBody(fly.CodeDenied, "scro: denied", ""))
	if d, err := c.Authorize(context.Background(), r); err != nil || d.Status != 200 {
		t.Fatalf("a GraphQL deny: %+v %v", d, err)
	}
	r.RequestID = "req_2"
	answer = wire(403, fly.RESTErrorBody(fly.StatusDenied, "scro: denied", ""))
	if _, err := c.Authorize(context.Background(), r); err == nil {
		t.Fatal("flaps' shape passed on /graphql")
	}
	r.RequestID, r.URL = "req_3", flyMachines
	if d, err := c.Authorize(context.Background(), r); err != nil || d.Status != 403 {
		t.Fatalf("flaps' shape on the Machines API: %+v %v", d, err)
	}
}

// TestStreamedCall: a call on a stream route carries body_streamed true, no
// body, an empty body SHA-256 and body_truncated true, and its allow's
// request hash takes "-" in place of the body SHA-256; every other call
// carries body_streamed false. A streamed call with a body is refused before
// the call.
func TestStreamedCall(t *testing.T) {
	var want string
	srv, calls := fakeGateProcess(t, func(w http.ResponseWriter, req wireRequest) {
		io.WriteString(w, `{"decision":"allow","credential_id":"github-main","request_hash":"`+want+`"}`)
	})
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, requests.New(nil, 0))
	r := sampleRequest(nil)
	r.Gate, r.Method, r.URL, r.BodyStreamed = fly.Gate, "PATCH", "https://registry.fly.io/v2/shop/blobs/uploads/u1", true
	want = RequestHash("github-main", r.Method, r.URL, r.Headers, StreamedBodySHA256)
	if d, err := c.Authorize(context.Background(), r); err != nil || !d.Allow {
		t.Fatalf("streamed: %+v %v", d, err)
	}
	got := (*calls)[0].body
	if !got.BodyStreamed || got.BodyB64 != "" || got.BodySHA256 != "" || !got.BodyTruncated {
		t.Fatalf("streamed call %+v", got)
	}
	// A hash over the empty body's SHA-256 is not the streamed call's.
	want = RequestHash("github-main", r.Method, r.URL, r.Headers, BodySHA256(nil))
	r.RequestID = "req_2"
	if _, err := c.Authorize(context.Background(), r); err == nil {
		t.Fatal("an allow hashed over the empty body passed a streamed call")
	}
	r.RequestID, r.Body = "req_3", []byte("x")
	if _, err := c.Authorize(context.Background(), r); err == nil || len(*calls) != 2 {
		t.Fatalf("a streamed call with a body: %v, %d calls", err, len(*calls))
	}
	r = sampleRequest([]byte("{}"))
	r.RequestID = "req_4"
	want = RequestHash("github-main", r.Method, r.URL, r.Headers, BodySHA256(r.Body))
	if _, err := c.Authorize(context.Background(), r); err != nil || (*calls)[2].body.BodyStreamed {
		t.Fatalf("a buffered call: %v %+v", err, (*calls)[2].body)
	}
}
