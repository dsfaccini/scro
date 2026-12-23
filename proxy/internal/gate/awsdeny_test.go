package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
)

// Regenerate with: go test ./internal/gate -run TestAWSDenyVectors -update
var update = flag.Bool("update", false, "rewrite docs/testdata/aws_denies.json")

const awsDeniesPath = "../../docs/testdata/aws_denies.json"

// awsDenyVectorID is the request id of every call in aws_denies.json.
const awsDenyVectorID = "req_q8Zr2mT5vX0bN7cK1dF4gA"

type awsDenyCase struct {
	Name        string `json:"name"`
	Host        string `json:"host"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	// Code and Message are an accepted deny's, the message decoded.
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	// Why names the rule a refused deny breaks.
	Why string `json:"why,omitempty"`
}

type awsDenyFile struct {
	Comment   string        `json:"comment"`
	RequestID string        `json:"request_id"`
	Accepted  []awsDenyCase `json:"accepted"`
	Refused   []awsDenyCase `json:"refused"`
}

const (
	iamHost     = "iam.amazonaws.com"
	stsHost     = "sts.eu-west-1.amazonaws.com"
	secretsHost = "secretsmanager.us-east-1.amazonaws.com"
	ssmHost     = "ssm.eu-west-1.amazonaws.com"
	ec2Host     = "ec2.us-east-1.amazonaws.com"
	sqHost      = "servicequotas.us-east-1.amazonaws.com"
	runtimeHost = "bedrock-runtime.us-east-1.amazonaws.com"
	bedrockHost = "bedrock.us-west-2.amazonaws.com"
	s3Host      = "s3.us-east-1.amazonaws.com"
	bucketHost  = "my-bucket.s3.eu-west-1.amazonaws.com"
	iamXMLNS    = "https://iam.amazonaws.com/doc/2010-05-08/"
	stsXMLNS    = "https://sts.amazonaws.com/doc/2011-06-15/"
)

// queryBody, restXMLBody and jsonBody fill the templates with a message
// already escaped for XML, or the decoded message for JSON.
func queryBody(xmlns, code, xmlMessage, requestID string) string {
	return `<ErrorResponse xmlns="` + xmlns + `"><Error><Type>Sender</Type><Code>` + code + `</Code><Message>` + xmlMessage +
		`</Message></Error><RequestId>` + requestID + `</RequestId></ErrorResponse>`
}

func ec2Body(code, xmlMessage, requestID string) string {
	return `<Response><Errors><Error><Code>` + code + `</Code><Message>` + xmlMessage +
		`</Message></Error></Errors><RequestID>` + requestID + `</RequestID></Response>`
}

func restXMLBody(code, xmlMessage, requestID string) string {
	return `<Error><Code>` + code + `</Code><Message>` + xmlMessage + `</Message><RequestId>` + requestID + `</RequestId></Error>`
}

func jsonBody(code, message string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(map[string]string{"__type": code, "message": message})
	return strings.TrimSuffix(b.String(), "\n")
}

func buildAWSDenies() awsDenyFile {
	const id = awsDenyVectorID
	const denied = "scro: iam.role_write (iam:CreateRole) on role r needs an approval\nAsk the person to allow it on scro."
	const pending = "scro: bedrock.job_create (bedrock:CreateModelCustomizationJob) on job j is waiting for approval (approval apr_1)\nApprove it on scro, then run the same request again within 15 minutes."
	quoted := `scro: s3:PutObject on "my-bucket/a & b <1>.txt" needs an approval`
	quotedXML := `scro: s3:PutObject on "my-bucket/a &amp; b &lt;1&gt;.txt" needs an approval`
	// Exactly 4096 code points once decoded: ten entities count one each.
	longXML := strings.Repeat("&amp;", 10) + strings.Repeat("ü", 4086)
	long := strings.Repeat("&", 10) + strings.Repeat("ü", 4086)
	longJSON := strings.Repeat("ü", 4096)
	ok := func(name, host string, status int, ct, body, code, msg string) awsDenyCase {
		return awsDenyCase{Name: name, Host: host, Status: status, ContentType: ct, Body: body, Code: code, Message: msg}
	}
	no := func(name, host string, status int, ct, body, why string) awsDenyCase {
		return awsDenyCase{Name: name, Host: host, Status: status, ContentType: ct, Body: body, Why: why}
	}
	return awsDenyFile{
		Comment: "AWS deny shapes (docs/formats.md \"Deny shapes\", docs/seam.md §1): for a call whose signing is not null, " +
			"the deny the proxy process accepts, and one refusal per rule. Each case's host names its row of the sigv4 host table, " +
			"and every call's request id is request_id. Bodies are the deny's body string. internal/gate TestAWSDenyVectors " +
			"writes and checks this file; the AWS gate's answers.ts runs it too.",
		RequestID: id,
		Accepted: []awsDenyCase{
			ok("query AccessDenied", iamHost, 403, "text/xml", queryBody(iamXMLNS, "AccessDenied", denied, id), "AccessDenied", denied),
			ok("query ScroApprovalPending, regional STS", stsHost, 403, "text/xml", queryBody(stsXMLNS, "ScroApprovalPending", pending, id), "ScroApprovalPending", pending),
			ok("ec2 AccessDenied", ec2Host, 403, "text/xml", ec2Body("AccessDenied", denied, id), "AccessDenied", denied),
			ok("ec2 ScroApprovalPending", ec2Host, 403, "text/xml", ec2Body("ScroApprovalPending", pending, id), "ScroApprovalPending", pending),
			ok("json AccessDeniedException", secretsHost, 403, "application/x-amz-json-1.1", jsonBody("AccessDeniedException", denied), "AccessDeniedException", denied),
			ok("json AccessDeniedException, servicequotas", sqHost, 403, "application/x-amz-json-1.1", jsonBody("AccessDeniedException", denied), "AccessDeniedException", denied),
			ok("json ScroApprovalPending", ssmHost, 403, "application/x-amz-json-1.1", jsonBody("ScroApprovalPending", pending), "ScroApprovalPending", pending),
			ok("rest-json AccessDeniedException, runtime", runtimeHost, 403, "application/json", jsonBody("AccessDeniedException", denied), "AccessDeniedException", denied),
			ok("rest-json ScroApprovalPending, control plane", bedrockHost, 403, "application/json", jsonBody("ScroApprovalPending", pending), "ScroApprovalPending", pending),
			ok("rest-xml AccessDenied", s3Host, 403, "application/xml", restXMLBody("AccessDenied", denied, id), "AccessDenied", denied),
			ok("rest-xml ScroApprovalPending, bucket host", bucketHost, 403, "application/xml", restXMLBody("ScroApprovalPending", pending, id), "ScroApprovalPending", pending),
			ok("status 400", iamHost, 400, "text/xml", queryBody(iamXMLNS, "AccessDenied", denied, id), "AccessDenied", denied),
			ok("status 409", runtimeHost, 409, "application/json", jsonBody("AccessDeniedException", denied), "AccessDeniedException", denied),
			ok("raw quotes and the three entities in XML", s3Host, 403, "application/xml", restXMLBody("AccessDenied", quotedXML, id), "AccessDenied", quoted),
			ok("raw quotes in JSON", secretsHost, 403, "application/x-amz-json-1.1", jsonBody("AccessDeniedException", quoted), "AccessDeniedException", quoted),
			ok("4096 code points once decoded, XML", iamHost, 403, "text/xml", queryBody(iamXMLNS, "AccessDenied", longXML, id), "AccessDenied", long),
			ok("4096 code points, JSON", runtimeHost, 403, "application/json", jsonBody("AccessDeniedException", longJSON), "AccessDeniedException", longJSON),
			ok("one code point", s3Host, 403, "application/xml", restXMLBody("AccessDenied", "x", id), "AccessDenied", "x"),
		},
		Refused: []awsDenyCase{
			no("status 200", iamHost, 200, "text/xml", queryBody(iamXMLNS, "AccessDenied", denied, id), "status 200"),
			no("status 429", runtimeHost, 429, "application/json", jsonBody("AccessDeniedException", denied), "status 429, which botocore retries"),
			no("status 500", s3Host, 500, "application/xml", restXMLBody("AccessDenied", denied, id), "status 500"),
			no("status 399", s3Host, 399, "application/xml", restXMLBody("AccessDenied", denied, id), "status under 400"),
			no("json content type on a json host", secretsHost, 403, "application/json", jsonBody("AccessDeniedException", denied), "content type of another protocol"),
			no("content type with charset", iamHost, 403, "text/xml; charset=utf-8", queryBody(iamXMLNS, "AccessDenied", denied, id), "content type not exactly the protocol's"),
			no("no-gate deny", runtimeHost, 403, "text/plain", "scro: this gate process runs no gate aws", "text/plain, the no-gate deny"),
			no("json code on a query host", iamHost, 403, "text/xml", queryBody(iamXMLNS, "AccessDeniedException", denied, id), "code of the other protocol family"),
			no("query template on EC2 host", ec2Host, 403, "text/xml", queryBody("http://ec2.amazonaws.com/doc/2016-11-15", "AccessDenied", denied, id), "wrong EC2 XML error envelope"),
			no("RequestId case on EC2 host", ec2Host, 403, "text/xml", strings.Replace(ec2Body("AccessDenied", denied, id), "RequestID", "RequestId", 2), "EC2 uses RequestID"),
			no("json code on EC2 host", ec2Host, 403, "text/xml", ec2Body("AccessDeniedException", denied, id), "code of the other protocol family"),
			no("query code on a json host", ssmHost, 403, "application/x-amz-json-1.1", jsonBody("AccessDenied", denied), "code of the other protocol family"),
			no("another code", runtimeHost, 403, "application/json", jsonBody("ThrottlingException", denied), "code outside the two"),
			no("extra JSON member", runtimeHost, 403, "application/json", `{"__type":"AccessDeniedException","message":"no","Message":"no"}`, "extra member"),
			no("duplicate JSON key", runtimeHost, 403, "application/json", `{"__type":"AccessDeniedException","message":"no","message":"yes"}`, "duplicate key"),
			no("JSON message not a string", secretsHost, 403, "application/x-amz-json-1.1", `{"__type":"AccessDeniedException","message":1}`, "message not a string"),
			no("JSON without message", secretsHost, 403, "application/x-amz-json-1.1", `{"__type":"AccessDeniedException"}`, "missing member"),
			no("wrong xmlns", iamHost, 403, "text/xml", queryBody(stsXMLNS, "AccessDenied", denied, id), "xmlns of another row"),
			no("RequestId of another call", s3Host, 403, "application/xml", restXMLBody("AccessDenied", denied, "req_Lw3nP8sQ0eR5tY2uI7oA9g"), "another call's request id"),
			no("no RequestId", s3Host, 403, "application/xml", `<Error><Code>AccessDenied</Code><Message>no</Message></Error>`, "RequestId missing"),
			no("Type Receiver", iamHost, 403, "text/xml", strings.Replace(queryBody(iamXMLNS, "AccessDenied", denied, id), "Sender", "Receiver", 1), "Type is not Sender"),
			no("XML declaration", s3Host, 403, "application/xml", `<?xml version="1.0" encoding="UTF-8"?>`+restXMLBody("AccessDenied", "no", id), "bytes outside the template"),
			no("trailing newline", s3Host, 403, "application/xml", restXMLBody("AccessDenied", "no", id)+"\n", "bytes outside the template"),
			no("raw <", s3Host, 403, "application/xml", restXMLBody("AccessDenied", "a <b> c", id), "raw < in XML text"),
			no("raw >", iamHost, 403, "text/xml", queryBody(iamXMLNS, "AccessDenied", "a > b", id), "raw > in XML text"),
			no("&quot;", s3Host, 403, "application/xml", restXMLBody("AccessDenied", "say &quot;no&quot;", id), "an entity outside the three"),
			no("numeric entity", iamHost, 403, "text/xml", queryBody(iamXMLNS, "AccessDenied", "a &#60; b", id), "an entity outside the three"),
			no("bare &", s3Host, 403, "application/xml", restXMLBody("AccessDenied", "a & b", id), "an & that starts no entity"),
			no("tab", s3Host, 403, "application/xml", restXMLBody("AccessDenied", "a\tb", id), "control character"),
			no("NUL escape in JSON", runtimeHost, 403, "application/json", `{"__type":"AccessDeniedException","message":"a\u0000b"}`, "control character"),
			no("CR in JSON", runtimeHost, 403, "application/json", jsonBody("AccessDeniedException", "a\r\nb"), "control character"),
			no("C1 control in JSON", runtimeHost, 403, "application/json", jsonBody("AccessDeniedException", "a\u0085b"), "control character (C1)"),
			no("empty message", runtimeHost, 403, "application/json", jsonBody("AccessDeniedException", ""), "empty message"),
			no("4097 code points", runtimeHost, 403, "application/json", jsonBody("AccessDeniedException", longJSON+"ü"), "message over 4096 code points"),
			no("4097 code points once decoded, XML", iamHost, 403, "text/xml", queryBody(iamXMLNS, "AccessDenied", longXML+"&amp;", id), "message over 4096 code points"),
			no("body over 64 KiB", s3Host, 403, "application/xml", restXMLBody("AccessDenied", strings.Repeat("a", 64<<10), id), "body over 64 KiB"),
		},
	}
}

// TestAWSDenyVectors writes and runs docs/testdata/aws_denies.json: each
// accepted deny passes checkAWSDeny for its host's row, and each refused one
// fails it.
func TestAWSDenyVectors(t *testing.T) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(buildAWSDenies()); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(awsDeniesPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(awsDeniesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", awsDeniesPath)
	}
	var file awsDenyFile
	if err := json.Unmarshal(onDisk, &file); err != nil {
		t.Fatal(err)
	}
	check := func(c awsDenyCase) error {
		row, ok := sigv4.Lookup(c.Host)
		if !ok {
			t.Fatalf("%s: %s is not in the sigv4 host table", c.Name, c.Host)
		}
		return checkAWSDeny(row, file.RequestID, Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)})
	}
	for _, c := range file.Accepted {
		if err := check(c); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	for _, c := range file.Refused {
		if err := check(c); err == nil {
			t.Errorf("%s: accepted, want refused (%s)", c.Name, c.Why)
		}
	}
	// The accepted messages decode as the file says.
	for _, c := range file.Accepted {
		row, _ := sigv4.Lookup(c.Host)
		var msg string
		switch row.Protocol {
		case sigv4.ProtocolQuery:
			msg, _ = xmlTemplate(c.Body, `<ErrorResponse xmlns="`+row.XMLNamespace+`"><Error><Type>Sender</Type><Code>`, `</Message></Error><RequestId>`+file.RequestID+`</RequestId></ErrorResponse>`, "AccessDenied")
		case sigv4.ProtocolEC2:
			msg, _ = xmlTemplate(c.Body, `<Response><Errors><Error><Code>`, `</Message></Error></Errors><RequestID>`+file.RequestID+`</RequestID></Response>`, "AccessDenied")
		case sigv4.ProtocolRestXML:
			msg, _ = xmlTemplate(c.Body, `<Error><Code>`, `</Message><RequestId>`+file.RequestID+`</RequestId></Error>`, "AccessDenied")
		default:
			msg, _ = jsonTemplate([]byte(c.Body), "AccessDeniedException")
		}
		if msg != c.Message {
			t.Errorf("%s: message decodes to %q, want %q", c.Name, msg, c.Message)
		}
	}
}

// For a call on the sigv4 host table the authorize call carries the row's
// signing, the record keeps it, and a deny outside the protocol's shape is an
// invalid answer; off the table signing is null and the GitHub shapes stand.
func TestAWSCall(t *testing.T) {
	var raw map[string]json.RawMessage
	srv := httptestServer(t, func(w http.ResponseWriter, body []byte) {
		json.Unmarshal(body, &raw)
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "application/json",
			"body": jsonBody("ScroApprovalPending", "scro: waiting"), "pending_approval": true})
	})
	row, _ := sigv4.Lookup(runtimeHost)
	r := sampleRequest([]byte(`{"messages":[]}`))
	r.Gate, r.URL, r.SigV4 = "aws", "https://"+runtimeHost+"/model/m/converse", &row
	table := requests.New(nil, 0)
	d, err := New(testGateProcess(t, srv.URL), time.Minute, nil, table).Authorize(context.Background(), r)
	if err != nil || d.Allow || !d.PendingApproval {
		t.Fatalf("Authorize = %+v, %v", d, err)
	}
	if string(raw["signing"]) != `{"service":"bedrock","region":"us-east-1","service_model":"bedrock-runtime"}` {
		t.Fatalf("signing on the call: %s", raw["signing"])
	}
	e, ok := table.Lookup(r.RequestID)
	if !ok || e.Signing == nil || *e.Signing != row.Signing() || e.State != requests.Pending {
		t.Fatalf("record %+v %v", e, ok)
	}

	// The GitHub JSON deny that passes off the table is invalid on it.
	srv = httptestServer(t, func(w http.ResponseWriter, body []byte) {
		json.Unmarshal(body, &raw)
		io.WriteString(w, `{"decision":"deny","status":403,"content_type":"application/json","body":"{\"message\":\"scro: no\"}","pending_approval":false}`)
	})
	if d, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), r); err == nil {
		t.Fatalf("a GitHub-shaped deny on an AWS call: %+v", d)
	}
	gh := sampleRequest(nil)
	if _, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), gh); err != nil {
		t.Fatal(err)
	}
	if string(raw["signing"]) != "null" {
		t.Fatalf("signing off the table: %s", raw["signing"])
	}
}

// httptestServer answers each authorize call with respond(body).
func httptestServer(t *testing.T, respond func(w http.ResponseWriter, body []byte)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		respond(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}
