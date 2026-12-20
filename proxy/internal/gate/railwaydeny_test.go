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

	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/requests"
)

const (
	railwayGraphQL = "https://backboard.railway.com/graphql/v2"
	railwayUp      = "https://backboard.railway.com/project/p1/environment/e1/up?serviceId=s1"
)

func TestCheckRailwayDeny(t *testing.T) {
	const apr = "apr_0123456789abcdef"
	gql := Request{Method: "POST", URL: railwayGraphQL}
	up := Request{Method: "POST", URL: railwayUp}
	ok := func(status int, body []byte) Decision {
		return Decision{Status: status, ContentType: "application/json", Body: body}
	}
	deny := func(msg string) []byte { return railway.ErrorBody(railway.CodeDenied, msg, "") }
	for name, c := range map[string]struct {
		r Request
		d Decision
	}{
		"policy deny":    {gql, ok(403, deny("scro: denied <x> & y"))},
		"ask":            {gql, ok(403, railway.ErrorBody(railway.CodeApprovalPending, "scro: waiting (approval "+apr+"); approve at https://gate.example/approvals/"+apr, apr))},
		"unclassified":   {gql, ok(400, deny("scro: denied: the gate railway does not know this route"))},
		"up route":       {up, ok(400, railway.UpErrorBody("scro: service.deploy is waiting for approval (approval "+apr+")"))},
		"another path":   {Request{Method: "POST", URL: "https://backboard.railway.com/graphql/internal"}, ok(403, deny("scro: x"))},
		"a quoted name":  {gql, ok(403, deny(`scro: denied on project "Not Auth\u200borized"`))},
		"a long message": {gql, ok(403, deny("scro: "+strings.Repeat("x", maxAWSDenyMessage-6)))},
	} {
		if err := checkRailwayDeny(c.r, c.d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		r Request
		d Decision
	}{
		"429":                      {gql, ok(429, deny("scro: x"))},
		"5xx":                      {gql, ok(503, deny("scro: x"))},
		"200":                      {gql, ok(200, deny("scro: x"))},
		"content type":             {gql, Decision{Status: 403, ContentType: "text/plain", Body: deny("scro: x")}},
		"ask no approval":          {gql, ok(403, railway.ErrorBody(railway.CodeApprovalPending, "scro: x", ""))},
		"ask bad approval":         {gql, ok(403, railway.ErrorBody(railway.CodeApprovalPending, "scro: x", "apr_x"))},
		"approval on a deny":       {gql, ok(403, railway.ErrorBody(railway.CodeDenied, "scro: x", apr))},
		"other code":               {gql, ok(403, railway.ErrorBody("FORBIDDEN", "scro: x", ""))},
		"no scro prefix":           {gql, ok(403, deny("denied"))},
		"control char":             {gql, ok(403, deny("scro: a\tb"))},
		"too long":                 {gql, ok(403, deny("scro: "+strings.Repeat("x", maxAWSDenyMessage)))},
		"not authorized":           {gql, ok(403, deny(`scro: denied on project "Not Authorized Users"`))},
		"project token":            {gql, ok(403, deny("scro: PROJECT TOKEN NOT FOUND"))},
		"two errors":               {gql, ok(403, []byte(`{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}},{"message":"scro: y","extensions":{"code":"SCRO_DENIED"}}]}`))},
		"no errors":                {gql, ok(403, []byte(`{"data":null,"errors":[]}`))},
		"data set":                 {gql, ok(403, []byte(`{"data":{},"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}}]}`))},
		"data absent":              {gql, ok(403, []byte(`{"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}}]}`))},
		"extra member":             {gql, ok(403, []byte(`{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}}],"x":1}`))},
		"extra in error":           {gql, ok(403, []byte(`{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"},"path":["me"]}]}`))},
		"extra in extensions":      {gql, ok(403, []byte(`{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED","traceId":"1"}}]}`))},
		"no extensions":            {gql, ok(403, []byte(`{"data":null,"errors":[{"message":"scro: x"}]}`))},
		"key case":                 {gql, ok(403, []byte(`{"data":null,"errors":[{"Message":"scro: x","extensions":{"code":"SCRO_DENIED"}}]}`))},
		"message not a string":     {gql, ok(403, []byte(`{"data":null,"errors":[{"message":["scro: x"],"extensions":{"code":"SCRO_DENIED"}}]}`))},
		"duplicate key":            {gql, ok(403, []byte(`{"data":null,"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}}]}`))},
		"two objects":              {gql, ok(403, append(deny("scro: x"), deny("scro: x")...))},
		"message shape on GraphQL": {gql, ok(403, railway.UpErrorBody("scro: x"))},
		"up route, 403":            {up, ok(403, railway.UpErrorBody("scro: x"))},
		"up route, envelope":       {up, ok(400, deny("scro: x"))},
		"up route, extra member":   {up, ok(400, []byte(`{"message":"scro: x","approval":"`+apr+`"}`))},
		"up route, no prefix":      {up, ok(400, railway.UpErrorBody("Failed"))},
		"up route, not authorized": {up, ok(400, railway.UpErrorBody("scro: Not Authorized"))},
	} {
		if err := checkRailwayDeny(c.r, c.d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const railwayDeniesPath = "../../docs/testdata/railway_denies.json"

// TestRailwayDenyVectors runs docs/testdata/railway_denies.json, which
// internal/proxy TestRailwayVectors writes: each accepted deny passes and
// each refused one fails, on the route it names.
func TestRailwayDenyVectors(t *testing.T) {
	raw, err := os.ReadFile(railwayDeniesPath)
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
		t.Fatalf("%s: %v", railwayDeniesPath, err)
	}
	for _, c := range f.Accepted {
		if err := checkRailwayDeny(Request{Method: c.Method, URL: c.URL}, Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err != nil {
			t.Errorf("accepted %s: %v", c.Name, err)
		}
	}
	for _, c := range f.Refused {
		if err := checkRailwayDeny(Request{Method: c.Method, URL: c.URL}, Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err == nil {
			t.Errorf("refused %s: accepted", c.Name)
		}
	}
}

// TestRailwayAuthorize: a call of the gate railway takes only a deny in the
// shape its route's CLI code prints.
func TestRailwayAuthorize(t *testing.T) {
	var answer string
	srv, _ := fakeGateProcess(t, func(w http.ResponseWriter, _ wireRequest) { io.WriteString(w, answer) })
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, requests.New(nil, 0))
	r := sampleRequest(nil)
	r.Gate, r.Method, r.URL = railway.Gate, "POST", railwayGraphQL
	wire := func(status int, body []byte) string {
		b, _ := json.Marshal(string(body))
		return `{"decision":"deny","status":` + strconv.Itoa(status) + `,"content_type":"application/json","body":` + string(b) + `,"pending_approval":false}`
	}
	answer = wire(403, railway.ErrorBody(railway.CodeDenied, "scro: denied", ""))
	if d, err := c.Authorize(context.Background(), r); err != nil || d.Status != 403 {
		t.Fatalf("an envelope deny: %+v %v", d, err)
	}
	r.RequestID = "req_2"
	answer = wire(403, railway.UpErrorBody("scro: denied"))
	if _, err := c.Authorize(context.Background(), r); err == nil {
		t.Fatal("a deny outside GraphQL's envelope passed on /graphql/v2")
	}
	r.RequestID, r.URL = "req_3", railwayUp
	answer = wire(400, railway.UpErrorBody("scro: denied"))
	if d, err := c.Authorize(context.Background(), r); err != nil || d.Status != 400 {
		t.Fatalf("a message deny on the up route: %+v %v", d, err)
	}
}
