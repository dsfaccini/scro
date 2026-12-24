package admin_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const recordID = "req_q8Zr2mT5vX0bN7cK1dF4gA"

// sampleRecord is an authorize call with a query string and header values,
// none of which may reach a log.
func sampleRecord(id string) requests.Record {
	return requests.Record{
		RequestID: id, Gate: "github", AgentID: "laptop-claude", AgentAddr: "203.0.113.7",
		CredentialIDs: []string{"github-acme", "github-octo"}, Method: "PUT",
		URL:      "https://api.github.com/repos/Octo/Hello/pulls/12/merge?secret-query=q1&x=%2F",
		Headers:  map[string]string{"accept": "application/vnd.github+json", "user-agent": "gh/2.0 header-value-h1"},
		BodyHMAC: strings.Repeat("0a", 32), BodyTruncated: false,
	}
}

// newRecordsEnv is an env whose request table holds one held record.
func newRecordsEnv(t *testing.T, trusted string) (*env, *requests.Table) {
	t.Helper()
	e := newEnv(t)
	table := requests.New(e.clock.Now, 0)
	table.Held(sampleRecord(recordID))
	e.requests = table
	if trusted != "" {
		e.trustedProxy = netip.MustParseAddr(trusted)
	}
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)
	return e, table
}

func (e *env) getRecord(id, remote string, xff ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest("GET", "/v1/requests/"+id, nil)
	r.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: e.readCookie})
	if remote != "" {
		r.RemoteAddr = remote
	}
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

// GET /v1/requests/{request_id} answers every member of the call but the
// body and the credential stamps, byte for byte, with arrival time and held state, and no assertion.
func TestRequestRecord(t *testing.T) {
	t.Parallel()
	e, table := newRecordsEnv(t, "")
	rec := e.getRecord(recordID, "198.51.100.4:51000")
	if rec.Code != http.StatusOK {
		t.Fatalf("record = %d %s", rec.Code, rec.Body.String())
	}
	checkSecurityHeaders(t, "/v1/requests/{id}", rec)
	var got map[string]any
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.UseNumber()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{"agent_addr", "agent_id", "arrived_at", "body_hmac", "body_truncated", "credential_ids", "gate", "headers", "held", "method", "request_id", "signing", "url", "viewer_addr"}
	if !slices.Equal(keys, want) {
		t.Fatalf("members %v, want %v", keys, want)
	}
	s := sampleRecord(recordID)
	if got["url"] != s.URL || got["method"] != "PUT" || got["gate"] != "github" || got["agent_id"] != "laptop-claude" ||
		got["agent_addr"] != "203.0.113.7" || got["body_hmac"] != s.BodyHMAC || got["body_truncated"] != false ||
		got["held"] != true || got["arrived_at"] != "2026-10-23T12:00:00Z" || got["viewer_addr"] != "198.51.100.4" {
		t.Fatalf("record = %v", got)
	}
	// The URL goes out as sent: no HTML escaping of & or the percent-encoding.
	if !strings.Contains(rec.Body.String(), `"url":"https://api.github.com/repos/Octo/Hello/pulls/12/merge?secret-query=q1&x=%2F"`) {
		t.Fatalf("url not byte for byte: %s", rec.Body.String())
	}
	if ids := got["credential_ids"].([]any); len(ids) != 2 || ids[1] != "github-octo" {
		t.Fatalf("credential_ids = %v", ids)
	}
	if h := got["headers"].(map[string]any); h["user-agent"] != s.Headers["user-agent"] {
		t.Fatalf("headers = %v", h)
	}
	if err := table.Answered(recordID, requests.OutcomePending); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.getRecord(recordID, "").Body.String(), `"held":false`) {
		t.Fatal("an answered call still reads as held")
	}
	if !strings.Contains(e.getRecord(recordID, "").Body.String(), `"signing":null`) {
		t.Fatal("a GitHub record reads signing other than null")
	}
	aws := sampleRecord("req_Lw3nP8sQ0eR5tY2uI7oA9g")
	aws.Gate, aws.URL = "aws", "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse"
	aws.Signing = &sigv4.Signing{Service: "bedrock", Region: "us-east-1", ServiceModel: "bedrock-runtime"}
	table.Held(aws)
	if body := e.getRecord(aws.RequestID, "").Body.String(); !strings.Contains(body, `"body_truncated":false,"signing":{"service":"bedrock","region":"us-east-1","service_model":"bedrock-runtime"},`) {
		t.Fatalf("an AWS record: %s", body)
	}
	if logs := e.logs.String(); strings.Contains(logs, "secret-query") || strings.Contains(logs, "header-value-h1") || strings.Contains(logs, "Octo/Hello") {
		t.Fatalf("a record reached the log: %s", logs)
	}
}

// A record that is gone, never was, or an id of the wrong form answers 404
// not_found; without a table every id does.
func TestRequestRecordGone(t *testing.T) {
	t.Parallel()
	e, _ := newRecordsEnv(t, "")
	for _, id := range []string{"req_Lw3nP8sQ0eR5tY2uI7oA9g", "req_short", "apr_q8Zr2mT5vX0bN7cK1dF4gA", recordID + "x"} {
		rec := e.getRecord(id, "")
		var body map[string]string
		if rec.Code != http.StatusNotFound || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body["error"] != "not_found" || body["message"] == "" {
			t.Errorf("%s: %d %s, want 404 not_found", id, rec.Code, rec.Body.String())
		}
	}
	e.clock.Advance(requests.TTL)
	if rec := e.getRecord(recordID, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("a record after 1 h: %d", rec.Code)
	}
	bare := newEnv(t)
	first, _ := bare.setUp()
	bare.unlock(first, 3600)
	if rec := bare.getRecord(recordID, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("no table: %d", rec.Code)
	}
}

// viewer_addr: the peer address, unmapped and without its port, unless the
// peer is SCRO_PROXY_VAULT_TRUSTED_PROXY; from that peer, the rightmost
// X-Forwarded-For entry, or null without a usable one (docs/seam.md §5).
func TestViewerAddr(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, trusted, remote string
		xff                   []string
		want                  any
	}{
		{"no trusted proxy", "", "198.51.100.4:1", []string{"203.0.113.7"}, "198.51.100.4"},
		{"mapped peer", "", "[::ffff:198.51.100.4]:1", nil, "198.51.100.4"},
		{"ipv6 peer", "", "[2001:DB8::1]:1", nil, "2001:db8::1"},
		{"untrusted peer with xff", "172.30.0.10", "172.30.0.11:1", []string{"203.0.113.7"}, "172.30.0.11"},
		{"trusted peer", "172.30.0.10", "172.30.0.10:1", []string{"203.0.113.7"}, "203.0.113.7"},
		{"trusted peer, mapped", "172.30.0.10", "[::ffff:172.30.0.10]:1", []string{"203.0.113.7"}, "203.0.113.7"},
		{"rightmost entry", "172.30.0.10", "172.30.0.10:1", []string{"10.9.9.9, 192.0.2.1", "198.51.100.9 , 203.0.113.7 "}, "203.0.113.7"},
		{"rightmost entry, mapped", "172.30.0.10", "172.30.0.10:1", []string{"::ffff:203.0.113.7"}, "203.0.113.7"},
		{"trusted peer without xff", "172.30.0.10", "172.30.0.10:1", nil, nil},
		{"trusted peer, xff not an address", "172.30.0.10", "172.30.0.10:1", []string{"203.0.113.7, unknown"}, nil},
		{"trusted peer, xff with a port", "172.30.0.10", "172.30.0.10:1", []string{"203.0.113.7:443"}, nil},
		{"loopback trusted", "127.0.0.1", "127.0.0.1:1", []string{"203.0.113.7"}, "203.0.113.7"},
		{"peer that does not parse", "", "pipe", nil, nil},
	}
	for _, c := range cases {
		e, _ := newRecordsEnv(t, c.trusted)
		rec := e.getRecord(recordID, c.remote, c.xff...)
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
			t.Fatalf("%s: %d %s", c.name, rec.Code, rec.Body.String())
		}
		if v, ok := got["viewer_addr"]; !ok || v != c.want {
			t.Errorf("%s: viewer_addr = %v (present %v), want %v", c.name, v, ok, c.want)
		}
	}
}

// gateAssertionJSON is an assertion in the WebAuthn JSON the vault page sends
// the gate process and the gate stores (docs/vault-relay.md §2).
func gateAssertionJSON(a webauthn.Assertion) map[string]any {
	b := base64.RawURLEncoding.EncodeToString
	return map[string]any{
		"id": b(a.CredentialID), "rawId": b(a.CredentialID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b(a.ClientDataJSON), "authenticatorData": b(a.AuthenticatorData), "signature": b(a.Signature),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// change is a base policy version's canonical change, which the proxy
// process never parses; the page sends its SHA-256.
var change = []byte(`{"base":null,"kind":"policy.version","nonce":"XWRrcnmAh46VnKOqsbi_xg","policy":{},"proposal":null}`)

func digest(b []byte) webauthn.Base64URL {
	sum := sha256.Sum256(b)
	return sum[:]
}

func (e *env) checkAssertion(challenge webauthn.Base64URL, assertion any) (int, map[string]any) {
	e.t.Helper()
	return e.do("POST", "/v1/verify-assertion", map[string]any{"challenge": challenge, "assertion": assertion})
}

// POST /v1/verify-assertion checks an assertion against the current passkey
// list as last verified, with no sign count, and changes nothing.
func TestVerifyAssertion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()

	as, err := first.cred.Assert(digest(change))
	if err != nil {
		t.Fatal(err)
	}
	status, resp := e.checkAssertion(digest(change), gateAssertionJSON(as))
	wantError(t, "before the first unlock", status, resp, http.StatusServiceUnavailable, "passkeys_unverified")

	e.unlock(first, 600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	before, _ := os.ReadFile(e.dir + "/state.json")

	status, resp = e.checkAssertion(digest(change), gateAssertionJSON(as))
	if status != 200 || resp["verified"] != true || resp["kind"] != "unlocks" || resp["credential_id"] != base64.RawURLEncoding.EncodeToString(first.cred.ID) {
		t.Fatalf("an old assertion by the phone: %d %v", status, resp)
	}
	// The same assertion again: no nonce is spent and no count is checked.
	if status, resp = e.checkAssertion(digest(change), gateAssertionJSON(as)); status != 200 || resp["verified"] != true {
		t.Fatalf("the same assertion twice: %d %v", status, resp)
	}
	byApprover, _ := approver.cred.Assert(digest(change))
	if status, resp = e.checkAssertion(digest(change), gateAssertionJSON(byApprover)); status != 200 || resp["verified"] != true || resp["kind"] != "approves only" {
		t.Fatalf("an assertion by the passkey that approves only: %d %v", status, resp)
	}
	after, _ := os.ReadFile(e.dir + "/state.json")
	if !bytes.Equal(before, after) {
		t.Fatal("the assertion check changed state.json")
	}

	notVerified := func(what string, challenge webauthn.Base64URL, a any) {
		t.Helper()
		status, resp := e.checkAssertion(challenge, a)
		if status != 200 || resp["verified"] != false || resp["credential_id"] != nil || resp["kind"] != nil {
			t.Errorf("%s: %d %v, want verified false", what, status, resp)
		}
	}
	notVerified("another change", digest([]byte(`{"kind":"policy.version"}`)), gateAssertionJSON(as))
	stranger := softpasskey.New(rpID, origin)
	sc, _, _ := stranger.Register(digest(change))
	sa, _ := sc.Assert(digest(change))
	notVerified("a passkey not on the list", digest(change), gateAssertionJSON(sa))
	for name, edit := range map[string]func(*softpasskey.Authenticator){
		"wrong origin":         func(a *softpasskey.Authenticator) { a.Origin = "https://scro.example.com" },
		"wrong rp id":          func(a *softpasskey.Authenticator) { a.RPID = "scro.example.com" },
		"wrong type":           func(a *softpasskey.Authenticator) { a.ClientDataType = "webauthn.create" },
		"no user presence":     func(a *softpasskey.Authenticator) { a.NoUP = true },
		"no user verification": func(a *softpasskey.Authenticator) { a.NoUV = true },
	} {
		saved := *e.auth
		edit(e.auth)
		bad, err := first.cred.Assert(digest(change))
		*e.auth = saved
		if err != nil {
			t.Fatal(err)
		}
		notVerified(name, digest(change), gateAssertionJSON(bad))
	}
	tampered := gateAssertionJSON(as)
	sig := as.Signature
	sig = append(bytes.Clone(sig[:len(sig)-1]), sig[len(sig)-1]^1)
	tampered["response"].(map[string]any)["signature"] = base64.RawURLEncoding.EncodeToString(sig)
	notVerified("a bad signature", digest(change), tampered)

	// A passkey since removed does not verify.
	e.mustAct(removeAction(approver), first.cred, nil, nil)
	notVerified("a removed passkey", digest(change), gateAssertionJSON(byApprover))

	if logs := e.logs.String(); !strings.Contains(logs, "assertion check") || strings.Contains(logs, "clientDataJSON") {
		t.Fatalf("log lines: %s", logs)
	}
}

// The body is the strict shape, at most 64 KiB, with a 32-byte challenge.
func TestVerifyAssertionRefusesBadBodies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	as, _ := first.cred.Assert(digest(change))
	good := gateAssertionJSON(as)
	edit := func(f func(m map[string]any)) map[string]any {
		raw, _ := json.Marshal(good)
		var m map[string]any
		json.Unmarshal(raw, &m)
		f(m)
		return m
	}
	for name, a := range map[string]any{
		"null":                    nil,
		"id differs from rawId":   edit(func(m map[string]any) { m["id"] = "AAAA" }),
		"type":                    edit(func(m map[string]any) { m["type"] = "password" }),
		"extension results":       edit(func(m map[string]any) { m["clientExtensionResults"] = map[string]any{"prf": map[string]any{}} }),
		"no extension results":    edit(func(m map[string]any) { delete(m, "clientExtensionResults") }),
		"unknown member":          edit(func(m map[string]any) { m["extra"] = 1 }),
		"unknown response member": edit(func(m map[string]any) { m["response"].(map[string]any)["attestationObject"] = "AAAA" }),
		"no signature":            edit(func(m map[string]any) { delete(m["response"].(map[string]any), "signature") }),
		"not base64url":           edit(func(m map[string]any) { m["rawId"] = "a+b/" }),
		"attachment":              edit(func(m map[string]any) { m["authenticatorAttachment"] = "hybrid" }),
	} {
		status, resp := e.checkAssertion(digest(change), a)
		wantError(t, name, status, resp, http.StatusBadRequest, "bad_request")
	}
	ok := edit(func(m map[string]any) {
		m["authenticatorAttachment"] = "platform"
		m["response"].(map[string]any)["userHandle"] = "dXNlcg"
	})
	if status, resp := e.checkAssertion(digest(change), ok); status != 200 || resp["verified"] != true {
		t.Fatalf("with userHandle and authenticatorAttachment: %d %v", status, resp)
	}
	status, resp := e.checkAssertion(webauthn.Base64URL(bytes.Repeat([]byte{1}, 31)), good)
	wantError(t, "a 31-byte challenge", status, resp, http.StatusBadRequest, "bad_request")
	status, resp = e.do("POST", "/v1/verify-assertion", []byte(`{"challenge":"`+strings.Repeat("A", admin.MaxBodyBytes)+`"}`))
	wantError(t, "over 64 KiB", status, resp, http.StatusRequestEntityTooLarge, "too_large")
	status, resp = e.do("GET", "/v1/verify-assertion", nil)
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d %v", status, resp)
	}
}

// The relay's production names are the ones of docs/vault-relay.md §1.
func TestRelayNamesMatchTheContract(t *testing.T) {
	t.Parallel()
	f, err := os.Open("../../docs/vault-relay.md")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var names []string
	inSection := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "## ") {
			inSection = strings.HasPrefix(line, "## 1.")
			continue
		}
		if !inSection || !strings.HasPrefix(line, "| `") || strings.HasPrefix(line, "| `{name}`") {
			continue
		}
		cell := strings.Split(line, "|")[1]
		for _, part := range strings.Split(cell, ",") {
			names = append(names, strings.Trim(strings.TrimSpace(part), "`"))
		}
	}
	if len(names) != 21 || !slices.Equal(names, admin.RelayNames) {
		t.Fatalf("vault-relay.md §1 names %v; admin.RelayNames %v", names, admin.RelayNames)
	}
}
