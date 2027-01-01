package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/sigv4check"
)

const (
	awsIAM     = "iam.amazonaws.com"
	awsRuntime = "bedrock-runtime.us-east-1.amazonaws.com"
	awsS3      = "s3.us-east-1.amazonaws.com"
	awsSecrets = "secretsmanager.us-east-1.amazonaws.com"
	awsSTS     = "sts.us-east-1.amazonaws.com"
	awsSSM     = "ssm.us-east-1.amazonaws.com"
	// awsARNPath is a Converse by application inference profile ARN, whose
	// "/" botocore encodes inside the model label.
	awsARNPath = "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aapplication-inference-profile%2Fabc123/converse"
	// testAWSKeyID and testAWSSecret are AWS's documentation key pair, the
	// one docs/testdata/sigv4.json signs with; never a real credential.
	testAWSKeyID  = "AKIAIOSFODNN7EXAMPLE"
	testAWSSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// addAWS stores aws-main, a credential with the gate aws and sigv4 on four
// table hosts, as the preset aws will, and three that do not fit their hosts:
// aws-ungated (no gate on a table host), aws-bearer (gate aws, a bearer
// injection) and aws-off-table (gate aws on the GitHub host).
func addAWS(h *harness) {
	rule := func(host, method, path string) allowlist.Rule {
		return allowlist.Rule{Host: host, Methods: []string{method}, Path: path}
	}
	sigv4On := func(hosts ...string) []store.Injection {
		var out []store.Injection
		for _, host := range hosts {
			out = append(out, store.Injection{Host: host, Scheme: store.SchemeSigV4})
		}
		return out
	}
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	h.state.creds = append(h.state.creds,
		store.Credential{
			ID: "aws-main", Gate: "aws",
			Allow: []allowlist.Rule{rule(awsRuntime, "*", "/**"), rule(awsS3, "*", "/**"), rule(awsIAM, "POST", "/"), rule(awsSecrets, "POST", "/"),
				// Wider than the preset, so a GET to IAM meets the refusals after the allowlist.
				rule(awsIAM, "GET", "/**")},
			Deny:   []allowlist.Rule{rule(awsRuntime, "*", "/model/*/invoke-with-bidirectional-stream")},
			Inject: sigv4On(awsRuntime, awsS3, awsIAM, awsSecrets),
		},
		store.Credential{ID: "aws-ungated", Allow: []allowlist.Rule{rule(awsSTS, "POST", "/")}, Inject: []store.Injection{{Host: awsSTS, Scheme: store.SchemeBearer}}},
		store.Credential{ID: "aws-bearer", Gate: "aws", Allow: []allowlist.Rule{rule(awsSSM, "POST", "/")}, Inject: []store.Injection{{Host: awsSSM, Scheme: store.SchemeBearer}}},
		store.Credential{ID: "aws-off-table", Gate: "aws", Allow: []allowlist.Rule{rule(h.ghHost, "*", "/aws-off/**")}, Inject: sigv4On(h.ghHost)},
	)
	h.state.secrets["aws-main"] = []byte(testAWSKeyID + ":" + testAWSSecret)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "aws-main", "aws-ungated", "aws-bearer", "aws-off-table")
	h.state.tokens[h.tokenID] = tok
}

// addSigV4 stores credential id with the gate aws, * /** and sigv4 on each
// host, and the documentation key pair, and lets the token use it.
func addSigV4(h *harness, id string, hosts ...string) {
	c := store.Credential{ID: id, Gate: "aws"}
	for _, host := range hosts {
		c.Allow = append(c.Allow, allowlist.Rule{Host: host, Methods: []string{"*"}, Path: "/**"})
		c.Inject = append(c.Inject, store.Injection{Host: host, Scheme: store.SchemeSigV4})
	}
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	h.state.creds = append(h.state.creds, c)
	h.state.secrets[id] = []byte(testAWSKeyID + ":" + testAWSSecret)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, id)
	h.state.tokens[h.tokenID] = tok
}

// awsHit is one request the fake AWS upstream received, with the verdict of
// its signature check.
type awsHit struct {
	method, uri string
	header      http.Header
	body        string
	err         error
}

// signature is the Signature field of the hit's Authorization.
func (h awsHit) signature() string {
	_, sig, _ := strings.Cut(h.header.Get("Authorization"), ", Signature=")
	return sig
}

// awsUpstream fakes every host of the sigv4 host table. It checks each
// request's signature with checkSigV4 and, unless answer is set, answers with
// the access key id, the secret access key and the signature it received, in
// a response header and the body.
type awsUpstream struct {
	mu     sync.Mutex
	hits   []awsHit
	answer func(w http.ResponseWriter)
}

func (up *awsUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	hit := awsHit{method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body), err: checkSigV4(r, body)}
	up.mu.Lock()
	up.hits = append(up.hits, hit)
	answer := up.answer
	up.mu.Unlock()
	if answer != nil {
		answer(w)
		return
	}
	sig := hit.signature()
	w.Header().Set("X-Amzn-Requestid", "echo "+testAWSKeyID+" "+sig)
	w.Header().Set("Content-Type", "text/xml")
	fmt.Fprintf(w, "<Echo><AccessKeyId>%s</AccessKeyId><Key>%s</Key><SignatureProvided>%s</SignatureProvided><Pair>%s:%s</Pair></Echo>",
		testAWSKeyID, testAWSSecret, sig, testAWSKeyID, testAWSSecret)
}

func (up *awsUpstream) received() []awsHit {
	up.mu.Lock()
	defer up.mu.Unlock()
	return slices.Clone(up.hits)
}

func (up *awsUpstream) setAnswer(f func(w http.ResponseWriter)) {
	up.mu.Lock()
	up.answer = f
	up.mu.Unlock()
}

// awsResolver resolves every amazonaws.com host to loopback.
type awsResolver struct{ Resolver }

func (r awsResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if strings.HasSuffix(host, ".amazonaws.com") {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return r.Resolver.LookupNetIP(ctx, network, host)
}

// newAWSHarness is newHarness with every amazonaws.com host sent to a fake
// AWS upstream (httptest's TLS server, with a leaf per host name from a CA
// the upstream roots trust). Upstream port 443 dials the fake.
func newAWSHarness(t *testing.T, opts ...func(*Config)) (*harness, *awsUpstream) {
	t.Helper()
	awsCA := sharedUpstreamCA(t)
	up := &awsUpstream{}
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return awsCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	route := func(c *Config) {
		c.UpstreamRoots.AddCert(awsCA.Certificate())
		c.Resolver = awsResolver{c.Resolver}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	}
	return newHarness(t, append([]func(*Config){route}, opts...)...), up
}

// checkSigV4 is the fake upstream's check of the signature of r, as
// received with body, under the documentation key pair.
func checkSigV4(r *http.Request, body []byte) error {
	return sigv4check.Check(r, body, testAWSKeyID, testAWSSecret)
}

// awsDo sends one raw request on a fresh terminated connection to host.
func (h *harness) awsDo(host, req string) result {
	h.t.Helper()
	conn, br := h.terminated(host + ":443")
	method, _, _ := strings.Cut(req, " ")
	if _, err := io.WriteString(conn, strings.ReplaceAll(req, "{host}", host)); err != nil {
		h.t.Fatal(err)
	}
	return readResult(h.t, br, method)
}

// checkAWSRefusal checks that r is kind in the AWS error shape of host's
// protocol, with no RequestId, since no refusal of the proxy process has one.
func checkAWSRefusal(t *testing.T, host string, r result, kind refusal) {
	t.Helper()
	spec := refusals[kind]
	if r.status != spec.status {
		t.Fatalf("status %d, want %d (%q)", r.status, spec.status, r.body)
	}
	want := strings.SplitN(spec.reason, "{route}", 2)[0]
	if kind == refAWSProtocol {
		if row, ok := sigv4.Lookup(host); ok {
			want = strings.TrimPrefix(awsProtocolMessage(row), "scro: ")
		}
	}
	code := "AccessDenied"
	if spec.status >= 500 {
		code = "ServiceUnavailable"
	}
	ct := r.header.Get("Content-Type")
	switch host {
	case awsIAM, awsSTS:
		typ := "Sender"
		if spec.status >= 500 {
			typ = "Receiver"
		}
		prefix := `<ErrorResponse xmlns="https://` + host[:3] + `.amazonaws.com/doc/`
		if ct != "text/xml" || !strings.HasPrefix(r.body, prefix) ||
			!strings.Contains(r.body, `<Error><Type>`+typ+`</Type><Code>`+code+`</Code><Message>scro: `+xmlText(want)) ||
			!strings.HasSuffix(r.body, `</Message></Error></ErrorResponse>`) {
			t.Fatalf("query shape: %q %q", ct, r.body)
		}
	case awsS3:
		if ct != "application/xml" || !strings.HasPrefix(r.body, `<Error><Code>`+code+`</Code><Message>scro: `+xmlText(want)) ||
			!strings.HasSuffix(r.body, `</Message></Error>`) {
			t.Fatalf("rest-xml shape: %q %q", ct, r.body)
		}
	case "ec2.us-east-1.amazonaws.com":
		if ct != "text/xml" || !strings.HasPrefix(r.body, `<Response><Errors><Error><Code>`+code+`</Code><Message>scro: `+xmlText(want)) ||
			!strings.HasSuffix(r.body, `</Message></Error></Errors></Response>`) {
			t.Fatalf("ec2 shape: %q %q", ct, r.body)
		}
	default:
		wantCT := "application/json"
		if host == awsSecrets || host == awsSSM {
			wantCT = "application/x-amz-json-1.1"
		}
		var body map[string]string
		dec := json.NewDecoder(strings.NewReader(r.body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil || ct != wantCT || len(body) != 2 || body["__type"] != code+"Exception" ||
			!strings.HasPrefix(body["message"], "scro: "+want) {
			t.Fatalf("json shape: %q %q", ct, r.body)
		}
	}
	if strings.Contains(r.body, "RequestId") || strings.Contains(r.body, "private-query") {
		t.Fatalf("refusal carries a request id or the query: %q", r.body)
	}
}

// The authorize call for a table host carries the row's signing and the
// declared headers that the request has; other headers are dropped, the
// x-amz ones the proxy process replaces among them. The record keeps
// signing. After the allow the proxy process signs what it sends, with its
// own x-amz-date, and the fake upstream's check of the signature passes.
func TestAWSAuthorizeCall(t *testing.T) {
	t.Parallel()
	table := requests.New(nil, 0)
	h, up := newAWSHarness(t, func(c *Config) { c.Requests = table })
	addAWS(h)
	var held requests.Entry
	h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
		held, _ = table.Lookup(req["request_id"].(string))
		allowAuthorize(w, r, req)
	})
	r := h.awsDo(awsRuntime, "POST "+awsARNPath+" HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n"+
		"X-Amzn-Bedrock-Guardrailidentifier: g1\r\nX-Amzn-Bedrock-Trace: ENABLED\r\nX-Amz-Date: 20260101T000000Z\r\nX-Amz-User-Agent: ua-private-value\r\n"+
		"X-Amzn-Trace-Id: Root=1\r\nAuthorization: AWS4-HMAC-SHA256 Credential=scro/x\r\nContent-Length: 2\r\n\r\n{}")
	if r.status != 200 {
		t.Fatalf("status %d %q", r.status, r.body)
	}
	calls := h.authorizeCalls()
	if len(calls) != 1 {
		t.Fatalf("authorize calls %d", len(calls))
	}
	c := calls[0].req
	signing, _ := json.Marshal(c["signing"])
	if c["gate"] != "aws" || !sameIDs(c["credential_ids"], "aws-main") || c["url"] != "https://"+awsRuntime+awsARNPath ||
		string(signing) != `{"region":"us-east-1","service":"bedrock","service_model":"bedrock-runtime"}` {
		t.Fatalf("authorize call %v", c)
	}
	hm, _ := c["headers"].(map[string]any)
	if len(hm) != 3 || hm["content-type"] != "application/json" || hm["x-amzn-bedrock-guardrailidentifier"] != "g1" || hm["x-amzn-bedrock-trace"] != "ENABLED" {
		t.Fatalf("authorize headers %v", hm)
	}
	if held.Signing == nil || held.Signing.ServiceModel != "bedrock-runtime" || held.Headers["x-amzn-bedrock-trace"] != "ENABLED" {
		t.Fatalf("record %+v", held)
	}
	hits := up.received()
	if len(hits) != 1 || len(h.hits()) != 0 {
		t.Fatalf("upstream hits %d", len(hits))
	}
	hit := hits[0]
	if hit.err != nil || hit.uri != awsARNPath || hit.body != "{}" || hit.header.Get("X-Amz-Date") != "20261023T120000Z" ||
		!strings.Contains(hit.header.Get("Authorization"), "/20261023/us-east-1/bedrock/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amzn-bedrock-guardrailidentifier;x-amzn-bedrock-trace, ") ||
		hit.header.Get("X-Amz-User-Agent") != "" || hit.header.Get("X-Amzn-Trace-Id") != "" || hit.header.Get("X-Amz-Content-Sha256") != "" {
		t.Fatalf("upstream got %s %v (%v)", hit.uri, hit.header, hit.err)
	}
}

func TestAWSCredentialSelection(t *testing.T) {
	t.Parallel()
	const (
		first  = "aws-first"
		second = "aws-second"
		one    = "scro-aws-first"
		two    = "scro-aws-second"
		keyID  = "AKIATESTSECONDKEYID1"
		key    = "test-only-second-signing-key"
		scope  = "/20261023/us-east-1/iam/aws4_request"
		auth   = "AWS4-HMAC-SHA256 Credential="
		fields = ", SignedHeaders=host;x-amz-date, Signature=00"
	)
	cases := []struct {
		name                string
		auth                []string
		sharedName          string
		legacy              bool
		disjointHosts       bool
		defaultPlaceholders bool
		noNames             bool
		otherToken          bool
		legacyNonAWS        bool
		want                string
		refusal             refusal
	}{
		{name: "first placeholder", auth: []string{auth + one + scope + fields}, want: first},
		{name: "second placeholder with reordered fields", auth: []string{
			"AWS4-HMAC-SHA256 Signature=00,Credential=" + two + scope + ",\tSignedHeaders=host;x-amz-date",
		}, want: second},
		{name: "group with shared names", auth: []string{auth + two + scope + fields}, sharedName: "AWS_ACCESS_KEY_ID", want: second},
		{name: "legacy singleton without authorization", legacy: true, want: first},
		{name: "legacy singleton with a real-looking client key", auth: []string{auth + testAWSKeyID + scope + fields}, legacy: true, want: first},
		{name: "legacy credentials without names on disjoint hosts", auth: []string{auth + "scro" + scope + fields}, disjointHosts: true, noNames: true, defaultPlaceholders: true, want: first},
		{name: "disjoint hosts", auth: []string{auth + one + scope + fields}, disjointHosts: true, want: first},
		{name: "placeholder of ineligible sibling", auth: []string{auth + two + scope + fields}, disjointHosts: true, refusal: refAWSCredentials},
		{name: "unknown placeholder on disjoint hosts", auth: []string{auth + "scro-unknown" + scope + fields}, disjointHosts: true, refusal: refAWSCredentials},
		{name: "ambiguous placeholder on disjoint hosts", auth: []string{auth + "scro" + scope + fields}, disjointHosts: true, defaultPlaceholders: true, refusal: refAWSCredentials},
		{name: "shared access key name on disjoint hosts", auth: []string{auth + two + scope + fields}, disjointHosts: true, sharedName: "AWS_ACCESS_KEY_ID", want: first},
		{name: "shared custom alias on disjoint hosts", auth: []string{auth + two + scope + fields}, disjointHosts: true, sharedName: "CUSTOM_AWS_KEY_ID", want: first},
		{name: "only a shared secret name", auth: []string{auth + two + scope + fields}, disjointHosts: true, sharedName: "AWS_SECRET_ACCESS_KEY", refusal: refAWSCredentials},
		{name: "only a shared session token name", auth: []string{auth + two + scope + fields}, disjointHosts: true, sharedName: "AWS_SESSION_TOKEN", refusal: refAWSCredentials},
		{name: "other token's credential", auth: []string{auth + two + scope + fields}, otherToken: true, want: first},
		{name: "mixed AWS and legacy non-AWS matches", auth: []string{auth + one + scope + fields}, legacyNonAWS: true, refusal: refSeveralCredentials},
		{name: "unknown placeholder", auth: []string{auth + "scro-aws-unknown" + scope + fields}, refusal: refAWSCredentials},
		{name: "missing authorization", refusal: refAWSCredentials},
		{name: "repeated authorization", auth: []string{auth + one + scope + fields, auth + two + scope + fields}, refusal: refAWSCredentials},
		{name: "repeated credential", auth: []string{auth + one + scope + ", Credential=" + two + scope + fields}, refusal: refAWSCredentials},
		{name: "invalid scope", auth: []string{auth + one + "/not-a-scope" + fields}, refusal: refAWSCredentials},
		{name: "duplicate effective placeholder", auth: []string{auth + "scro" + scope + fields}, sharedName: "AWS_ACCESS_KEY_ID", defaultPlaceholders: true, refusal: refAWSCredentials},
		{name: "gate names a different credential", auth: []string{auth + two + scope + fields}, want: second, refusal: refGateUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, up := newAWSHarness(t)
			up.setAnswer(func(w http.ResponseWriter) { w.WriteHeader(http.StatusOK) })
			addSigV4(h, first, awsIAM)
			if tc.disjointHosts {
				addSigV4(h, second, awsSTS)
			} else if !tc.legacy {
				addSigV4(h, second, awsIAM)
			}
			stamps := map[string]string{}
			h.state.mu.Lock()
			if tc.otherToken {
				tok := h.state.tokens[h.tokenID]
				tok.Credentials = slices.DeleteFunc(tok.Credentials, func(id string) bool { return id == second })
				h.state.tokens[h.tokenID] = tok
			}
			for i := range h.state.creds {
				c := &h.state.creds[i]
				switch c.ID {
				case first:
					c.Placeholder = one
					c.Env = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}
				case second:
					c.Placeholder = two
					c.Env = []string{"AWS_SECOND_ACCESS_KEY_ID", "AWS_SECOND_SECRET_ACCESS_KEY"}
					h.state.secrets[second] = []byte(keyID + ":" + key)
					if tc.legacyNonAWS {
						c.Gate = ""
						c.Inject[0].Scheme = store.SchemeBearer
					}
				default:
					continue
				}
				if tc.sharedName != "" {
					if !slices.Contains(c.Env, tc.sharedName) {
						c.Env = append(c.Env, tc.sharedName)
						slices.Sort(c.Env)
					}
					c.Group = "aws-group"
				}
				if tc.defaultPlaceholders {
					c.Placeholder = ""
				}
				if tc.noNames {
					c.Env = nil
				}
				c.Ciphertext = []byte(c.ID)
				stamps[c.ID] = c.Stamp()
			}
			h.state.mu.Unlock()
			if tc.refusal == refGateUnavailable {
				h.setAuthorize(allowAs(first))
			}
			req := "GET / HTTP/1.1\r\nHost: {host}\r\n"
			for _, auth := range tc.auth {
				req += "Authorization: " + auth + "\r\n"
			}
			r := h.awsDo(awsIAM, req+"\r\n")
			calls := h.authorizeCalls()
			if tc.want == "" {
				if len(calls) != 0 {
					t.Fatal("an unresolved placeholder reached the gate")
				}
			} else {
				if len(calls) != 1 {
					t.Fatalf("authorize calls = %d, want one", len(calls))
				}
				call := calls[0].req
				sentStamps, _ := call["credential_stamps"].(map[string]any)
				if !sameIDs(call["credential_ids"], tc.want) || len(sentStamps) != 1 || sentStamps[tc.want] != stamps[tc.want] {
					t.Fatalf("gate candidates = %v, stamps = %v, want %s and its stamp", call["credential_ids"], sentStamps, tc.want)
				}
				headers, _ := call["headers"].(map[string]any)
				if _, has := headers["authorization"]; has {
					t.Fatal("the client's Authorization reached the gate")
				}
			}
			hits := up.received()
			if tc.refusal != 0 {
				checkAWSRefusal(t, awsIAM, r, tc.refusal)
				h.state.mu.Lock()
				opens := h.state.opens
				h.state.mu.Unlock()
				if len(hits) != 0 || opens != 0 {
					t.Fatal("a refused request opened a credential or reached AWS")
				}
				return
			}
			if r.status != http.StatusOK || len(hits) != 1 {
				t.Fatalf("status = %d, upstream hits = %d, body = %q", r.status, len(hits), r.body)
			}
			hit := hits[0]
			id, secret := testAWSKeyID, testAWSSecret
			if tc.want == second {
				id, secret = keyID, key
			}
			signed := &http.Request{Method: hit.method, Host: awsIAM, RequestURI: hit.uri, Header: hit.header}
			if err := sigv4check.Check(signed, []byte(hit.body), id, secret); err != nil {
				t.Fatalf("the upstream request was not signed with %s: %v", tc.want, err)
			}
		})
	}
}

// TestAWSSignsVectors sends each request of docs/testdata/sigv4.json through
// the proxy process at the vectors' time, with the client's own signing
// headers as placeholders, for the query, json, rest-json and S3 protocols.
// The fake upstream must receive botocore's Authorization, the vectors'
// x-amz-date and, on S3 alone, their x-amz-content-sha256, and its own check
// of the bytes it received must pass. Its answer echoes the access key id,
// the secret access key and the signature, which reach the client redacted;
// none of them reaches the log.
func TestAWSSignsVectors(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/testdata/sigv4.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		Time            string `json:"time"`
		Vectors         []struct {
			Name              string            `json:"name"`
			Method            string            `json:"method"`
			URL               string            `json:"url"`
			Headers           map[string]string `json:"headers"`
			Body              string            `json:"body"`
			Authorization     string            `json:"authorization"`
			XAmzContentSHA256 string            `json:"x_amz_content_sha256"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse("20060102T150405Z", file.Time)
	if err != nil || file.AccessKeyID != testAWSKeyID || file.SecretAccessKey != testAWSSecret {
		t.Fatalf("vectors at %q with %s (%v)", file.Time, file.AccessKeyID, err)
	}
	h, up := newAWSHarness(t)
	h.mu.Lock()
	h.now = now
	h.mu.Unlock()
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	tok.ExpiresAt = now.Add(time.Hour)
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	var hosts []string
	for _, v := range file.Vectors {
		u, err := url.Parse(v.URL)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(hosts, u.Host) {
			hosts = append(hosts, u.Host)
		}
	}
	addSigV4(h, "aws-vectors", hosts...)
	var sigs []string
	for i, v := range file.Vectors {
		u, _ := url.Parse(v.URL)
		req := v.Method + " " + strings.TrimPrefix(v.URL, "https://"+u.Host) + " HTTP/1.1\r\nHost: {host}\r\n" +
			"Authorization: AWS4-HMAC-SHA256 Credential=scro/20200101/us-east-1/iam/aws4_request, SignedHeaders=host, Signature=00\r\n" +
			"X-Amz-Date: 20200101T000000Z\r\nX-Amz-Security-Token: ua-private-value\r\nX-Amz-Content-Sha256: UNSIGNED-PAYLOAD\r\n"
		for name, value := range v.Headers {
			req += name + ": " + value + "\r\n"
		}
		if v.Method != http.MethodGet {
			req += "Content-Length: " + strconv.Itoa(len(v.Body)) + "\r\n"
		}
		r := h.awsDo(u.Host, req+"\r\n"+v.Body)
		hits := up.received()
		if len(hits) != i+1 {
			t.Fatalf("%s: status %d %q, upstream hits %d", v.Name, r.status, r.body, len(hits))
		}
		hit := hits[i]
		if hit.err != nil {
			t.Errorf("%s: the fake upstream's check: %v", v.Name, hit.err)
		}
		if got := hit.header.Get("Authorization"); got != v.Authorization {
			t.Errorf("%s: Authorization\n%s\nwant\n%s", v.Name, got, v.Authorization)
		}
		if hit.header.Get("X-Amz-Date") != file.Time || hit.header.Get("X-Amz-Content-Sha256") != v.XAmzContentSHA256 ||
			hit.header.Get("X-Amz-Security-Token") != "" || hit.body != v.Body {
			t.Errorf("%s: upstream got %v %q", v.Name, hit.header, hit.body)
		}
		sig := hit.signature()
		sigs = append(sigs, sig)
		echo := r.header.Get("X-Amzn-Requestid") + r.body
		if r.status != 200 || strings.Count(echo, Redacted) != 7 {
			t.Errorf("%s: client got %d %q", v.Name, r.status, echo)
		}
		for _, form := range []string{testAWSKeyID, testAWSSecret, sig} {
			if strings.Contains(echo, form) {
				t.Errorf("%s: %q reached the client", v.Name, form)
			}
		}
	}
	logs := h.logs.String()
	for _, form := range append(sigs, testAWSKeyID, testAWSSecret) {
		if strings.Contains(logs, form) {
			t.Errorf("the log holds %q", form)
		}
	}
}

// checkSigV4 is the fake upstream's own check, so it must fail on any change
// to what was signed.
func TestCheckSigV4(t *testing.T) {
	t.Parallel()
	secret := []byte(testAWSKeyID + ":" + testAWSSecret)
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	signed := func(target, body string, header http.Header) *http.Request {
		out, _ := http.NewRequest("PUT", "https://"+awsS3+target, strings.NewReader(body))
		maps.Copy(out.Header, header)
		if _, err := Inject(out, store.Injection{Scheme: store.SchemeSigV4}, secret, now); err != nil {
			t.Fatal(err)
		}
		in := httptest.NewRequest("PUT", target, strings.NewReader(body))
		in.Host, in.Header = awsS3, out.Header
		return in
	}
	meta := http.Header{"X-Amz-Meta-A": {"1"}}
	if r := signed("/b/k?tagging=&x=1", "hello", meta); checkSigV4(r, []byte("hello")) != nil {
		t.Fatalf("a signed request fails: %v", checkSigV4(r, []byte("hello")))
	}
	for name, tamper := range map[string]func(r *http.Request) []byte{
		"body":                 func(*http.Request) []byte { return []byte("hellO") },
		"path":                 func(r *http.Request) []byte { r.RequestURI = "/b/K?tagging=&x=1"; return []byte("hello") },
		"query":                func(r *http.Request) []byte { r.RequestURI = "/b/k?tagging=&x=2"; return []byte("hello") },
		"signed header":        func(r *http.Request) []byte { r.Header.Set("X-Amz-Meta-A", "2"); return []byte("hello") },
		"unsigned x-amz-*":     func(r *http.Request) []byte { r.Header.Set("X-Amz-Acl", "public-read"); return []byte("hello") },
		"x-amz-content-sha256": func(r *http.Request) []byte { r.Header.Del("X-Amz-Content-Sha256"); return []byte("hello") },
		"x-amz-date":           func(r *http.Request) []byte { r.Header.Set("X-Amz-Date", "20261023T120001Z"); return []byte("hello") },
		"host":                 func(r *http.Request) []byte { r.Host = "s3.eu-west-1.amazonaws.com"; return []byte("hello") },
	} {
		r := signed("/b/k?tagging=&x=1", "hello", meta.Clone())
		if checkSigV4(r, tamper(r)) == nil {
			t.Errorf("%s: a tampered request passes", name)
		}
	}
}

// A deny for a call on a table host reaches the agent only in the
// protocol's template; any other deny, the no-gate one among them, is a 503
// in the protocol's shape. A HEAD deny goes without its body.
func TestAWSDenyChecked(t *testing.T) {
	t.Parallel()
	const deny = `{"__type":"ScroApprovalPending","message":"scro: waiting for approval"}`
	for name, tc := range map[string]struct {
		answer string
		status int
	}{
		"the template":     {`{"decision":"deny","status":403,"content_type":"application/json","body":` + jsonQuote(deny) + `,"pending_approval":true}`, 403},
		"a GitHub shape":   {`{"decision":"deny","status":403,"content_type":"application/json","body":"{\"message\":\"scro: no\"}","pending_approval":false}`, 503},
		"the no-gate deny": {`{"decision":"deny","status":403,"content_type":"text/plain","body":"scro: this gate process runs no gate aws","pending_approval":false}`, 503},
		"status 429":       {`{"decision":"deny","status":429,"content_type":"application/json","body":` + jsonQuote(deny) + `,"pending_approval":true}`, 503},
		"no pending":       {`{"decision":"deny","status":403,"content_type":"application/json","body":` + jsonQuote(deny) + `}`, 503},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			addAWS(h)
			h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) { io.WriteString(w, tc.answer) })
			r := h.awsDo(awsRuntime, "POST /model/m/converse HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}")
			if tc.status == 503 {
				checkAWSRefusal(t, awsRuntime, r, refGateUnavailable)
			} else if r.status != tc.status || r.header.Get("Content-Type") != "application/json" || r.body != deny {
				t.Fatalf("got %d %q %q", r.status, r.header.Get("Content-Type"), r.body)
			}
			if len(h.hits()) != 0 || h.state.opens != 0 {
				t.Fatal("upstream contacted or credential opened after a deny")
			}
		})
	}
	h := newHarness(t)
	addAWS(h)
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, req map[string]any) {
		body := "<Error><Code>AccessDenied</Code><Message>scro: no</Message><RequestId>" + req["request_id"].(string) + "</RequestId></Error>"
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "application/xml", "body": body, "pending_approval": false})
	})
	if r := h.awsDo(awsS3, "HEAD /b/k HTTP/1.1\r\nHost: {host}\r\n\r\n"); r.status != 403 || r.body != "" {
		t.Fatalf("HEAD deny: %d %q", r.status, r.body)
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Each refusal of docs/design/aws-proxy.md §4 comes before the body is read
// and the gate is called, in the protocol's error shape.
func TestAWSRefusalsBeforeGate(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		host, req string
		kind      refusal
	}{
		"presigned URL":            {awsS3, "GET /b/k?X-Amz-Signature=abc&q=private-query HTTP/1.1\r\nHost: {host}\r\n\r\n", refQueryAuth},
		"presigned, lowercase":     {awsRuntime, "GET /model/m/converse?x-amz-credential=a HTTP/1.1\r\nHost: {host}\r\n\r\n", refQueryAuth},
		"SigV2 presigned URL":      {awsS3, "GET /b/k?AWSAccessKeyId=AKIAEXAMPLE&Signature=abc&Expires=1 HTTP/1.1\r\nHost: {host}\r\n\r\n", refQueryAuth},
		"aws-chunked":              {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nContent-Encoding: aws-chunked\r\nContent-Length: 2\r\n\r\n{}", refAWSChunked},
		"x-amz-trailer":            {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Trailer: x-amz-checksum-crc32\r\nContent-Length: 2\r\n\r\n{}", refAWSChunked},
		"STREAMING- payload":       {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Content-Sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER\r\nContent-Length: 2\r\n\r\n{}", refAWSChunked},
		"decoded content length":   {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Decoded-Content-Length: 5\r\nContent-Length: 2\r\n\r\n{}", refAWSChunked},
		"gzip on IAM":              {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}", refContentEncoding},
		"gzip on Bedrock":          {awsRuntime, "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}", refContentEncoding},
		"x-amz-foo":                {awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Foo: ua-private-value\r\n\r\n", refUndeclaredHeader},
		"SSE-C key":                {awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Server-Side-Encryption-Customer-Key: ua-private-value\r\n\r\n", refUndeclaredHeader},
		"x-amz-mfa":                {awsS3, "DELETE /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Mfa: ua-private-value\r\n\r\n", refUndeclaredHeader},
		"object lock token":        {awsS3, "PUT /b?object-lock HTTP/1.1\r\nHost: {host}\r\nX-Amz-Bucket-Object-Lock-Token: ua-private-value\r\nContent-Length: 0\r\n\r\n", refUndeclaredHeader},
		"x-amzn-bedrock-foo":       {awsRuntime, "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nX-Amzn-Bedrock-Foo: 1\r\nContent-Length: 2\r\n\r\n{}", refUndeclaredHeader},
		"x-amz-meta-a twice":       {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Meta-A: 1\r\nX-Amz-Meta-A: 2\r\nContent-Length: 0\r\n\r\n", refDuplicateHeader},
		"x-amz-meta-a in two case": {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Meta-A: 1\r\nx-amz-meta-a: 2\r\nContent-Length: 0\r\n\r\n", refDuplicateHeader},
		"x-amz-target twice":       {awsSecrets, "POST / HTTP/1.1\r\nHost: {host}\r\nX-Amz-Target: secretsmanager.ListSecrets\r\nx-amz-target: secretsmanager.DeleteSecret\r\nContent-Length: 2\r\n\r\n{}", refDuplicateHeader},
		"access point alias":       {awsS3, "GET /ap-abc-s3alias/k HTTP/1.1\r\nHost: {host}\r\n\r\n", refReservedBucket},
		"directory bucket":         {awsS3, "GET /b--usw2-az1--x-s3 HTTP/1.1\r\nHost: {host}\r\n\r\n", refReservedBucket},
		"query on IAM":             {awsIAM, "GET /?Action=CreateAccessKey&q=private-query HTTP/1.1\r\nHost: {host}\r\n\r\n", refQueryString},
		"bare ? on Secrets Mgr":    {awsSecrets, "POST /? HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}", refQueryString},
		"raw + in a query":         {awsRuntime, "GET /async-invoke?a=b+c HTTP/1.1\r\nHost: {host}\r\n\r\n", refNoCanonicalForm},
		"// on Bedrock":            {awsRuntime, "POST /model//converse HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}", refNoCanonicalForm},
		"trailing / on Bedrock":    {awsRuntime, "POST /model/m/converse/ HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}", refNoCanonicalForm},
		"// in an S3 key":          {awsS3, "GET /b/a//k HTTP/1.1\r\nHost: {host}\r\n\r\n", refNoCanonicalForm},
		"S3 key not UriEncoded":    {awsS3, "GET /b/a:k HTTP/1.1\r\nHost: {host}\r\n\r\n", refNoCanonicalForm},
		"a tab in a header":        {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Meta-A: a\tb\r\nContent-Length: 0\r\n\r\n", refNoCanonicalForm},
		"%2E on Bedrock":           {awsRuntime, "POST /model/%2E/converse HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}", refNotAllowed},
		"a space before the colon": {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Meta-A : ua-private-value\r\nContent-Length: 0\r\n\r\n", refHeaderName},
		"a Bedrock name and space": {awsRuntime, "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nX-Amzn-Bedrock-Trace : ENABLED\r\nContent-Length: 2\r\n\r\n{}", refHeaderName},
		"range on IAM":             {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-10\r\nContent-Length: 0\r\n\r\n", refRangeOrConditional},
		"if-range on IAM":          {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nIf-Range: \"e1\"\r\nContent-Length: 0\r\n\r\n", refRangeOrConditional},
		"if-match on IAM":          {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nIf-Match: \"e1\"\r\nContent-Length: 0\r\n\r\n", refRangeOrConditional},
		"if-none-match on IAM":     {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nIf-None-Match: \"e1\"\r\nContent-Length: 0\r\n\r\n", refRangeOrConditional},
		"if-modified-since on IAM": {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nIf-Modified-Since: Mon, 02 Jan 2006 15:04:05 GMT\r\nContent-Length: 0\r\n\r\n", refRangeOrConditional},
		"if-unmodified-since":      {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nIf-Unmodified-Since: Mon, 02 Jan 2006 15:04:05 GMT\r\nContent-Length: 0\r\n\r\n", refRangeOrConditional},
		"smithy-protocol on IAM":   {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nSmithy-Protocol: rpc-v2-cbor\r\nContent-Length: 0\r\n\r\n", refAWSProtocol},
		"smithy-protocol on S3":    {awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\nSmithy-Protocol: rpc-v2-cbor\r\n\r\n", refAWSProtocol},
		"smithy-protocol dup":      {awsSecrets, "POST / HTTP/1.1\r\nHost: {host}\r\nSmithy-Protocol: rpc-v2-cbor\r\nsmithy-protocol: rpc-v2-cbor\r\nContent-Length: 2\r\n\r\n{}", refAWSProtocol},
		"smithy-protocol space":    {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nSmithy-Protocol : rpc-v2-cbor\r\nContent-Length: 0\r\n\r\n", refHeaderName},
		"x-amzn-target on IAM":     {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nX-Amzn-Target: IAM.ListUsers\r\nContent-Length: 0\r\n\r\n", refUndeclaredHeader},
		"x-amzn-query-mode on IAM": {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nX-Amzn-Query-Mode: true\r\nContent-Length: 0\r\n\r\n", refUndeclaredHeader},
		"x-amz-target on IAM":      {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nX-Amz-Target: secretsmanager.GetSecretValue\r\nContent-Length: 0\r\n\r\n", refAWSProtocol},
		"x-amz-target on S3":       {awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Target: secretsmanager.GetSecretValue\r\n\r\n", refAWSProtocol},
		"Accept cbor on IAM":       {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nAccept: application/cbor\r\nContent-Length: 0\r\n\r\n", refAWSProtocol},
		"Accept cbor dup on S3":    {awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\nAccept: application/xml\r\nAccept: application/vnd.x+cbor\r\n\r\n", refAWSProtocol},
		"Content-Type cbor on IAM": {awsIAM, "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/cbor\r\nContent-Length: 0\r\n\r\n", refAWSProtocol},
		"Content-Type cbor on BR":  {awsRuntime, "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/cbor\r\nContent-Length: 2\r\n\r\n{}", refAWSProtocol},
		"Content-Type twice":       {awsSecrets, "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", refDuplicateHeader},
		"Content-Encoding twice":   {awsS3, "PUT /b/k HTTP/1.1\r\nHost: {host}\r\nContent-Encoding: gzip\r\nContent-Encoding: br\r\nContent-Length: 0\r\n\r\n", refDuplicateHeader},
		"Accept twice":             {awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\nAccept: application/xml\r\nAccept: text/xml\r\n\r\n", refDuplicateHeader},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			addAWS(h)
			checkAWSRefusal(t, c.host, h.awsDo(c.host, c.req), c.kind)
			if len(h.authorizeCalls()) != 0 || len(h.hits()) != 0 || h.state.opens != 0 {
				t.Fatal("the gate, upstream or the vault was reached")
			}
		})
	}
}

// Even when an allow rule is wider than POST /, sigv4.Check refuses non-root
// RPC paths (such as Smithy RPC v2 /service/<svc>/operation/<op>) before the
// gate or upstream sees the request.
func TestAWSRefusalsRPCPath(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ host, req string }{
		"RPC v2 path on IAM":     {awsIAM, "POST /service/IAM/operation/ListUsers HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n"},
		"RPC v2 path on Secrets": {awsSecrets, "POST /service/SecretsManager/operation/GetSecretValue HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			addAWS(h)
			h.state.mu.Lock()
			for i := range h.state.creds {
				if h.state.creds[i].ID == "aws-main" {
					h.state.creds[i].Allow = append(h.state.creds[i].Allow,
						allowlist.Rule{Host: awsIAM, Methods: []string{"POST"}, Path: "/**"},
						allowlist.Rule{Host: awsSecrets, Methods: []string{"POST"}, Path: "/**"},
					)
				}
			}
			h.state.mu.Unlock()
			checkAWSRefusal(t, c.host, h.awsDo(c.host, c.req), refAWSProtocol)
			if len(h.authorizeCalls()) != 0 || len(h.hits()) != 0 || h.state.opens != 0 {
				t.Fatal("the gate, upstream or the vault was reached")
			}
		})
	}
}

// TestAWSProtocolRefusalMessages verifies that refAWSProtocol advises / only
// for RPC protocols (query, EC2, json) and advises keeping the REST operation
// path (without advising /) for REST protocols (REST-XML, REST-JSON).
func TestAWSProtocolRefusalMessages(t *testing.T) {
	t.Parallel()
	const bedrockHost = "bedrock.us-east-1.amazonaws.com"
	const ec2Host = "ec2.us-east-1.amazonaws.com"
	for name, c := range map[string]struct {
		host     string
		req      string
		wantText string
		wantRoot bool
	}{
		"IAM RPC advises root path": {
			host:     awsIAM,
			req:      "POST / HTTP/1.1\r\nHost: {host}\r\nAccept: application/cbor\r\nContent-Length: 0\r\n\r\n",
			wantText: "scro: " + refusals[refAWSProtocol].reason,
			wantRoot: true,
		},
		"EC2 RPC advises root path": {
			host:     ec2Host,
			req:      "POST / HTTP/1.1\r\nHost: {host}\r\nAccept: application/cbor\r\nContent-Length: 0\r\n\r\n",
			wantText: "scro: " + refusals[refAWSProtocol].reason,
			wantRoot: true,
		},
		"Secrets Manager RPC advises root path": {
			host:     awsSecrets,
			req:      "POST / HTTP/1.1\r\nHost: {host}\r\nSmithy-Protocol: rpc-v2-cbor\r\nContent-Length: 2\r\n\r\n{}",
			wantText: "scro: " + refusals[refAWSProtocol].reason,
			wantRoot: true,
		},
		"S3 GetObject REST-XML preserves operation path": {
			host:     awsS3,
			req:      "GET /my-bucket/object HTTP/1.1\r\nHost: {host}\r\nAccept: application/cbor\r\n\r\n",
			wantText: "scro: " + awsProtocolRESTReason,
			wantRoot: false,
		},
		"Bedrock ListFoundationModels REST-JSON preserves operation path": {
			host:     bedrockHost,
			req:      "GET /foundation-models HTTP/1.1\r\nHost: {host}\r\nAccept: application/cbor\r\n\r\n",
			wantText: "scro: " + awsProtocolRESTReason,
			wantRoot: false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			addAWS(h)
			if c.host == bedrockHost || c.host == ec2Host {
				addSigV4(h, "aws-extra", c.host)
			}
			r := h.awsDo(c.host, c.req)
			checkAWSRefusal(t, c.host, r, refAWSProtocol)
			var gotMsg string
			switch c.host {
			case awsIAM, awsS3, ec2Host:
				if !strings.Contains(r.body, "<Message>"+xmlText(c.wantText)+"</Message>") {
					t.Fatalf("unexpected xml message: %q", r.body)
				}
				gotMsg = c.wantText
			default:
				var body struct {
					Message string `json:"message"`
				}
				if err := json.Unmarshal([]byte(r.body), &body); err != nil {
					t.Fatalf("decode json body %q: %v", r.body, err)
				}
				if body.Message != c.wantText {
					t.Fatalf("message = %q, want %q", body.Message, c.wantText)
				}
				gotMsg = body.Message
			}
			if c.wantRoot != strings.Contains(gotMsg, "on /") {
				t.Fatalf("message %q: contains 'on /' = %v, want %v", gotMsg, strings.Contains(gotMsg, "on /"), c.wantRoot)
			}
			if !c.wantRoot && !strings.Contains(gotMsg, "REST operation path") {
				t.Fatalf("REST message %q does not advise preserving the REST operation path", gotMsg)
			}
		})
	}
}

// TestAWSInvalidMediaTypeRefusalMessages verifies that malformed, empty, or
// multi-value Accept / Content-Type headers receive syntax-specific guidance
// instead of CBOR removal advice, while actual CBOR headers keep CBOR advice.
func TestAWSInvalidMediaTypeRefusalMessages(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		host     string
		req      string
		wantText string
		noCBOR   bool
	}{
		"malformed Accept": {
			host:     awsIAM,
			req:      "POST / HTTP/1.1\r\nHost: {host}\r\nAccept: application/json (x)\r\nContent-Length: 0\r\n\r\n",
			wantText: "scro: " + awsInvalidAcceptReason,
			noCBOR:   true,
		},
		"multi-value non-CBOR Content-Type": {
			host:     awsRuntime,
			req:      "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json, text/plain\r\nContent-Length: 2\r\n\r\n{}",
			wantText: "scro: " + awsInvalidContentTypeReason,
			noCBOR:   true,
		},
		"multi-value CBOR-first Content-Type": {
			host:     awsRuntime,
			req:      "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/cbor, application/json\r\nContent-Length: 2\r\n\r\n{}",
			wantText: "scro: " + awsInvalidContentTypeReason,
			noCBOR:   true,
		},
		"multi-value CBOR-second Content-Type": {
			host:     awsRuntime,
			req:      "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json, application/cbor\r\nContent-Length: 2\r\n\r\n{}",
			wantText: "scro: " + awsInvalidContentTypeReason,
			noCBOR:   true,
		},
		"empty Content-Type": {
			host:     awsRuntime,
			req:      "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Type: \r\nContent-Length: 2\r\n\r\n{}",
			wantText: "scro: " + awsInvalidContentTypeReason,
			noCBOR:   true,
		},
		"CBOR Content-Type keeps CBOR guidance": {
			host:     awsRuntime,
			req:      "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/cbor\r\nContent-Length: 0\r\n\r\n",
			wantText: "scro: " + awsProtocolRESTReason,
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			addAWS(h)
			r := h.awsDo(c.host, c.req)
			if r.status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%q)", r.status, r.body)
			}
			var gotMsg string
			if c.host == awsIAM {
				if !strings.Contains(r.body, "<Message>"+xmlText(c.wantText)+"</Message>") {
					t.Fatalf("unexpected xml message: %q", r.body)
				}
				gotMsg = c.wantText
			} else {
				var body struct {
					Message string `json:"message"`
				}
				if err := json.Unmarshal([]byte(r.body), &body); err != nil {
					t.Fatalf("decode json body %q: %v", r.body, err)
				}
				gotMsg = body.Message
				if gotMsg != c.wantText {
					t.Fatalf("message = %q, want %q", gotMsg, c.wantText)
				}
			}
			if c.noCBOR && strings.Contains(gotMsg, "CBOR") {
				t.Fatalf("syntax refusal unexpectedly mentioned CBOR: %q", gotMsg)
			}
		})
	}
}

// Every refusal on a table host, the proxy process's existing ones included,
// takes the protocol's shape: 4xx as AccessDenied, 5xx as ServiceUnavailable.
func TestAWSRefusalShapes(t *testing.T) {
	t.Parallel()
	for _, host := range []string{awsIAM, awsSecrets, awsRuntime, awsS3} {
		t.Run(host, func(t *testing.T) {
			h := newHarness(t)
			addAWS(h)
			checkAWSRefusal(t, host, h.awsDo(host, "DELETE /x/%2E/y?q=private-query HTTP/1.1\r\nHost: {host}\r\n\r\n"), refNotAllowed)
			checkAWSRefusal(t, host, h.awsDo(host, "get / HTTP/1.1\r\nHost: {host}\r\n\r\n"), refMethod)
			h.state.setUnlocked(false)
			checkAWSRefusal(t, host, h.awsDo(host, "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n"), refVaultLocked)
		})
	}
	h := newHarness(t)
	addAWS(h)
	if r := h.awsDo(awsS3, "HEAD /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Foo: 1\r\n\r\n"); r.status != 400 || r.body != "" || r.header.Get("Content-Type") != "application/xml" {
		t.Fatalf("HEAD refusal: %d %q %q", r.status, r.header.Get("Content-Type"), r.body)
	}
}

// forwarded refuses a name under a declared prefix that is not an HTTP token,
// as Go's http.ReadRequest keeps one with a space before the colon, and drops
// any other such name, which no forwarded or declared name matches.
func TestForwardedHeaderName(t *testing.T) {
	t.Parallel()
	_, err := forwarded(http.Header{"X-Amz-Meta-A ": {"v"}}, extraHeaders(sigv4.Gate, false, false, false))
	if !errors.Is(err, errHeaderName) || headerRefusal(err) != refHeaderName {
		t.Fatalf("forwarded = %v", err)
	}
	fwd, err := forwarded(http.Header{"Content-Type ": {"v"}, "X-Amz-Meta-A": {"v"}}, extraHeaders(sigv4.Gate, false, false, false))
	if err != nil || len(fwd) != 1 || fwd["x-amz-meta-a"] != "v" {
		t.Fatalf("forwarded = %v, %v", fwd, err)
	}
}

// A credential that does not fit its host is refused before the gate: no
// gate or a bearer injection on a table host, and the gate aws off it, as a
// credential stored before C33's put checks could be.
func TestAWSCredentialMustFitTheHost(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	addAWS(h)
	checkAWSRefusal(t, awsSTS, h.awsDo(awsSTS, "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n"), refNotAWSCredential)
	checkAWSRefusal(t, awsSSM, h.awsDo(awsSSM, "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n"), refNotAWSCredential)
	conn, br := h.terminated(h.ghHost)
	r := raw(t, conn, br, "GET /aws-off/x HTTP/1.1\r\nHost: "+h.ghHost+"\r\n\r\n")
	var body map[string]string
	if json.Unmarshal([]byte(r.body), &body) != nil || r.status != 403 || !strings.HasPrefix(body["message"], "scro: the matching credential does not fit this host") {
		t.Fatalf("gate aws off the table: %d %q", r.status, r.body)
	}
	if len(h.authorizeCalls()) != 0 || h.state.opens != 0 {
		t.Fatal("the gate or the vault was reached")
	}
}

// On the rest-json rows a %2F inside one segment passes the allowlist and
// matches as one segment, so the preset's deny rule still holds for a model
// by ARN; S3 and IAM keep D16's refusal.
func TestAWSEncodedSlash(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	addAWS(h)
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		io.WriteString(w, `{"decision":"deny","status":403,"content_type":"application/json","body":"{\"__type\":\"AccessDeniedException\",\"message\":\"scro: no\"}","pending_approval":false}`)
	})
	if r := h.awsDo(awsRuntime, "POST "+awsARNPath+" HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}"); r.status != 403 || len(h.authorizeCalls()) != 1 {
		t.Fatalf("Converse by ARN: %d %q, calls %d", r.status, r.body, len(h.authorizeCalls()))
	}
	stream := strings.Replace(awsARNPath, "/converse", "/invoke-with-bidirectional-stream", 1)
	denied := h.awsDo(awsRuntime, "POST "+stream+" HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}")
	checkAWSRefusal(t, awsRuntime, denied, refDenyRule)
	// The preset's note names a host template; the stored rule names a real region.
	if want := "a deny rule matches: scro cannot sign its events, so it fails even if allowed; for text use converse-stream."; !strings.Contains(denied.body, want) {
		t.Fatalf("bidirectional stream refusal %q, want %q", denied.body, want)
	}
	checkAWSRefusal(t, awsS3, h.awsDo(awsS3, "GET /b/a%2Fb HTTP/1.1\r\nHost: {host}\r\n\r\n"), refNotAllowed)
	checkAWSRefusal(t, awsIAM, h.awsDo(awsIAM, "GET /a%2Fb HTTP/1.1\r\nHost: {host}\r\n\r\n"), refNotAllowed)
	if len(h.authorizeCalls()) != 1 {
		t.Fatalf("authorize calls %d", len(h.authorizeCalls()))
	}
	conn, br := h.terminated(h.ghHost)
	if r := raw(t, conn, br, "GET /repos/o/a%2Fb HTTP/1.1\r\nHost: "+h.ghHost+"\r\n\r\n"); r.status != 403 {
		t.Fatalf("a %%2F off the table: %d", r.status)
	}
}

// awsCall is a POST / as the SDK sends one to an IAM, STS or SSM host, for
// an operation that mints.
func awsCall(host string) string {
	if host == awsSSM {
		return "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-amz-json-1.1\r\nX-Amz-Target: AmazonSSM.CreateActivation\r\nContent-Length: 2\r\n\r\n{}"
	}
	body := "Action=CreateAccessKey&Version=2010-05-08"
	if host == awsSTS {
		body = "Action=GetSessionToken&Version=2011-06-15"
	}
	return "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded; charset=utf-8\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n" + body
}

// answerWith makes the fake AWS upstream answer 200 with body, the content
// type ct and a response header that holds value.
func answerWith(up *awsUpstream, ct, body, value string) {
	up.setAnswer(func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Amzn-Requestid", value)
		io.WriteString(w, body)
	})
}

// TestAWSMintGuard: an IAM, STS or SSM answer that carries a marker, as an
// XML element or a JSON key, under either content type, reaches the client
// as the mint guard's 403 in the host's shape, with no byte of the original,
// and leaves one log line that names the credential, the host and the
// marker, never a value.
func TestAWSMintGuard(t *testing.T) {
	t.Parallel()
	h, up := newAWSHarness(t)
	addSigV4(h, "aws-mint", awsIAM, awsSTS, awsSSM)
	const minted = "minted-value-0123456789"
	n := 0
	for _, host := range []string{awsIAM, awsSTS, awsSSM} {
		for _, m := range sigv4.MintMarkers {
			for _, body := range []string{"<R><Credentials><" + m + ">" + minted + "</" + m + "></Credentials></R>", `{"Credentials":{"` + m + `":"` + minted + `"}}`} {
				for _, ct := range []string{"text/xml", "application/x-amz-json-1.1"} {
					answerWith(up, ct, body, minted)
					r := h.awsDo(host, awsCall(host))
					checkAWSRefusal(t, host, r, refMintGuard)
					if strings.Contains(r.body, minted) || r.header.Get("X-Amzn-Requestid") != "" {
						t.Fatalf("%s %s %s: the original reached the client: %v %q", host, m, ct, r.header, r.body)
					}
					n++
				}
			}
		}
	}
	if len(up.received()) != n {
		t.Fatalf("upstream hits %d, want %d", len(up.received()), n)
	}
	var lines []string
	for _, line := range strings.Split(h.logs.String(), "\n") {
		if strings.Contains(line, "msg=request") {
			lines = append(lines, line)
		}
	}
	if len(lines) != n {
		t.Fatalf("%d request log lines for %d requests", len(lines), n)
	}
	for i, line := range lines {
		m := sigv4.MintMarkers[i/4%len(sigv4.MintMarkers)]
		if !strings.Contains(line, "credential=aws-mint") || !strings.Contains(line, "decision=deny status=403") ||
			!strings.Contains(line, "(marker "+m+")") || strings.Contains(line, minted) {
			t.Fatalf("log line %d: %s", i, line)
		}
	}
}

// The mint guard passes an answer whose marker sits only inside an escaped
// JSON string, an SSM session's TokenValue (C31), any answer of S3, Secrets
// Manager or Bedrock, and an IAM answer of exactly the bound; one byte more is
// a 502 in the host's shape.
func TestAWSMintGuardPasses(t *testing.T) {
	t.Parallel()
	h, up := newAWSHarness(t)
	addSigV4(h, "aws-mint", awsIAM, awsSTS, awsSSM)
	addSigV4(h, "aws-data", awsS3, awsSecrets, awsRuntime)
	for _, c := range []struct{ host, req, body string }{
		{awsIAM, awsCall(awsIAM), `{"Output":"{\"SecretAccessKey\":\"v\"}"}`},
		{awsSTS, awsCall(awsSTS), `{"Output":"{\"SessionToken\":\"v\"}"}`},
		{awsSSM, awsCall(awsSSM), `{"SessionId":"s","StreamUrl":"wss://ssmmessages.us-east-1.amazonaws.com/v1/data-channel/s","TokenValue":"t"}`},
		{awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\n\r\n", "<SessionToken>v</SessionToken>"},
		{awsSecrets, "POST / HTTP/1.1\r\nHost: {host}\r\nX-Amz-Target: secretsmanager.GetSecretValue\r\nContent-Length: 2\r\n\r\n{}", `{"SecretString":"{\"SecretAccessKey\":\"v\"}","SessionToken":"v"}`},
		{awsRuntime, "POST /model/m/converse HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}", `{"output":{"SecretAccessKey":"v"}}`},
	} {
		answerWith(up, "application/json", c.body, "id")
		if r := h.awsDo(c.host, c.req); r.status != 200 || r.body != c.body {
			t.Errorf("%s: %d %q", c.host, r.status, r.body)
		}
	}
	big := strings.Repeat("a", MintGuardMaxBytes)
	answerWith(up, "text/xml", big, "id")
	if r := h.awsDo(awsIAM, awsCall(awsIAM)); r.status != 200 || len(r.body) != len(big) {
		t.Errorf("an answer of the bound: %d, %d bytes", r.status, len(r.body))
	}
	answerWith(up, "text/xml", big+"a", "id")
	checkAWSRefusal(t, awsIAM, h.awsDo(awsIAM, awsCall(awsIAM)), refMintGuardTooLarge)
}

// gzipped is s gzip-compressed.
func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := io.WriteString(zw, s); err != nil || zw.Close() != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// crc32Header is the x-amz-checksum-crc32 value of b: its CRC32, big-endian,
// in base64.
func crc32Header(b []byte) string {
	return base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(b)))
}

// encodedAnswer makes the fake AWS upstream answer status with body as given,
// under the Content-Encoding encoding, with its Content-Length, its checksum
// header, the Content-Range when set, and a response header that holds the
// access key id.
func encodedAnswer(up *awsUpstream, status int, encoding, contentRange string, body []byte) {
	up.setAnswer(func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", encoding)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("X-Amz-Checksum-Crc32", crc32Header(body))
		w.Header().Set("X-Amzn-Requestid", "id "+testAWSKeyID)
		if contentRange != "" {
			w.Header().Set("Content-Range", contentRange)
		}
		w.WriteHeader(status)
		w.Write(body)
	})
}

// TestAWSObjectReadRelaysEncodedBytes: on the S3 rows the proxy process asks
// for no encoding and decodes none (C63). An object stored with a
// Content-Encoding, read whole, virtual-hosted, with
// response-content-encoding or with Range, reaches the client byte for byte
// with its Content-Encoding, Content-Length and checksum header: the body
// unscrubbed, even where the stored bytes hold the access key id, and the
// header scrubbed as any.
func TestAWSObjectReadRelaysEncodedBytes(t *testing.T) {
	t.Parallel()
	h, up := newAWSHarness(t)
	const bucketHost = "my-bucket.s3.us-east-1.amazonaws.com"
	addSigV4(h, "aws-s3", awsS3, bucketHost)
	object := gzipped(t, "a stored object, gzip-encoded\n")
	for _, c := range []struct {
		name, host, req, encoding, contentRange string
		status                                  int
		body                                    []byte
	}{
		{"whole", awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\nX-Amz-Checksum-Mode: ENABLED\r\n\r\n", "gzip", "", 200, object},
		{"virtual-hosted", bucketHost, "GET /dir/k?versionId=v1 HTTP/1.1\r\nHost: {host}\r\n\r\n", "gzip", "", 200, object},
		{"response-content-encoding", awsS3, "GET /b/k?response-content-encoding=gzip HTTP/1.1\r\nHost: {host}\r\n\r\n", "gzip", "", 200, object},
		{"Range", awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-9\r\n\r\n", "gzip", "bytes 0-9/" + strconv.Itoa(len(object)), 206, object[:10]},
		{"stored bytes with the key id", awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\n\r\n", "br", "", 200, []byte("stored " + testAWSKeyID + " bytes")},
	} {
		t.Run(c.name, func(t *testing.T) {
			encodedAnswer(up, c.status, c.encoding, c.contentRange, c.body)
			n := len(up.received())
			r := h.awsDo(c.host, c.req)
			if r.status != c.status || r.body != string(c.body) || r.header.Get("Content-Encoding") != c.encoding ||
				r.header.Get("Content-Length") != strconv.Itoa(len(c.body)) || r.header.Get("X-Amz-Checksum-Crc32") != crc32Header(c.body) ||
				r.header.Get("Content-Range") != c.contentRange {
				t.Fatalf("client got %d %v %q", r.status, r.header, r.body)
			}
			if got := r.header.Get("X-Amzn-Requestid"); got != "id "+Redacted {
				t.Fatalf("response header %q", got)
			}
			hits := up.received()
			if len(hits) != n+1 {
				t.Fatalf("upstream hits %d", len(hits)-n)
			}
			hit := hits[n]
			if hit.err != nil || hit.header.Get("Accept-Encoding") != "" || c.contentRange != "" && hit.header.Get("Range") != "bytes=0-9" {
				t.Fatalf("upstream got %v (%v)", hit.header, hit.err)
			}
		})
	}
}

// Every S3 answer but an object read's encoded 2xx, and every answer of the
// other table hosts, keeps the scrub and D84 (C63): an encoded subresource,
// ListParts, list, error or PutObject answer on S3 is a 502 in the S3 shape,
// an unencoded object read is scrubbed, and on Bedrock the transport still
// asks for gzip and decodes it for the scrub, while with Range an encoded
// answer is a 502.
func TestAWSEncodedAnswersKeepD84(t *testing.T) {
	t.Parallel()
	h, up := newAWSHarness(t)
	addSigV4(h, "aws-data", awsS3, awsRuntime)
	encoded := gzipped(t, "encoded "+testAWSKeyID)
	for _, c := range []struct {
		req    string
		status int
	}{
		{"GET /b/k?acl HTTP/1.1\r\nHost: {host}\r\n\r\n", 200},
		{"GET /b/k?uploadId=u1 HTTP/1.1\r\nHost: {host}\r\n\r\n", 200},
		{"GET /b?list-type=2 HTTP/1.1\r\nHost: {host}\r\n\r\n", 200},
		{"GET /b/k HTTP/1.1\r\nHost: {host}\r\n\r\n", 404},
		{"PUT /b/k HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n", 200},
	} {
		encodedAnswer(up, c.status, "gzip", "", encoded)
		r := h.awsDo(awsS3, c.req)
		checkAWSRefusal(t, awsS3, r, refUpstreamEncoding)
		if strings.Contains(r.body, testAWSKeyID) {
			t.Fatalf("%q: the 502 carries the key id", c.req)
		}
	}
	up.setAnswer(nil)
	if r := h.awsDo(awsS3, "GET /b/k HTTP/1.1\r\nHost: {host}\r\n\r\n"); r.status != 200 || strings.Contains(r.body, testAWSKeyID) || !strings.Contains(r.body, Redacted) {
		t.Fatalf("unencoded object read: %d %q", r.status, r.body)
	}
	up.setAnswer(func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(encoded)
	})
	invoke := "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}"
	r := h.awsDo(awsRuntime, invoke)
	hits := up.received()
	if r.status != 200 || r.header.Get("Content-Encoding") != "" || r.body != "encoded "+Redacted || hits[len(hits)-1].header.Get("Accept-Encoding") != "gzip" {
		t.Fatalf("Bedrock, decoded: %d %v %q", r.status, r.header, r.body)
	}
	ranged := strings.Replace(invoke, "\r\n\r\n", "\r\nRange: bytes=0-9\r\n\r\n", 1)
	checkAWSRefusal(t, awsRuntime, h.awsDo(awsRuntime, ranged), refUpstreamEncoding)
}

// TestAWSMintGuardPartial: an IAM, STS or SSM answer with status 206 or a
// Content-Range reaches the client as the mint guard's 403 in the host's
// shape, with no byte of the original, marker or none (C64): a slice can hold
// a credential's value and only its closing tag.
func TestAWSMintGuardPartial(t *testing.T) {
	t.Parallel()
	h, up := newAWSHarness(t)
	addSigV4(h, "aws-mint", awsIAM, awsSTS, awsSSM)
	const slice = "minted-value-0123456789</SecretAccessKey></Credentials></R>"
	if sigv4.MintMarker([]byte(slice)) != "" {
		t.Fatal("the slice carries a marker")
	}
	for _, host := range []string{awsIAM, awsSTS, awsSSM} {
		for _, c := range []struct {
			status       int
			contentRange string
		}{{206, "bytes 40-99/100"}, {206, ""}, {200, "bytes 0-59/60"}, {416, "bytes */100"}} {
			up.setAnswer(func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "text/xml")
				if c.contentRange != "" {
					w.Header().Set("Content-Range", c.contentRange)
				}
				w.WriteHeader(c.status)
				io.WriteString(w, slice)
			})
			r := h.awsDo(host, awsCall(host))
			checkAWSRefusal(t, host, r, refMintGuardPartial)
			if strings.Contains(r.body, "minted-value") || r.header.Get("Content-Range") != "" {
				t.Fatalf("%s %d: the original reached the client: %v %q", host, c.status, r.header, r.body)
			}
		}
	}
	if len(up.received()) != 12 {
		t.Fatalf("upstream hits %d", len(up.received()))
	}
}

// TestAWSSigV4MultiEncodingScrubbed verifies that a SigV4 secret access key
// echoed percent-encoded or base64-encoded at any alignment is scrubbed from
// response bodies and headers.
func TestAWSSigV4MultiEncodingScrubbed(t *testing.T) {
	t.Parallel()
	h, up := newAWSHarness(t)
	addSigV4(h, "aws-enc", awsRuntime)
	pct := strings.ReplaceAll(testAWSSecret, "/", "%2F")
	b64Off1 := base64.StdEncoding.EncodeToString(append([]byte{0x11}, []byte(testAWSSecret)...))
	core1 := base64.RawStdEncoding.EncodeToString(append([]byte{0x11}, []byte(testAWSSecret)...))
	core1 = core1[2 : len(core1)-1]
	if (1+len(testAWSSecret))%3 == 0 {
		core1 = base64.RawStdEncoding.EncodeToString(append([]byte{0x11}, []byte(testAWSSecret)...))[2:]
	}
	up.setAnswer(func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Amzn-Requestid", pct)
		io.WriteString(w, `{"p":"`+pct+`","b":"`+b64Off1+`"}`)
	})
	invoke := "POST /model/m/invoke HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}"
	r := h.awsDo(awsRuntime, invoke)
	if r.status != 200 {
		t.Fatalf("status %d body %q", r.status, r.body)
	}
	if r.header.Get("X-Amzn-Requestid") != Redacted {
		t.Fatalf("header = %q, want %q", r.header.Get("X-Amzn-Requestid"), Redacted)
	}
	if strings.Contains(r.body, pct) || strings.Contains(r.body, core1) || strings.Count(r.body, Redacted) != 2 {
		t.Fatalf("body = %q", r.body)
	}
}
