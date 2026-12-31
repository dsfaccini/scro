package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/sigv4check"
)

const (
	r2Account = "023e105f4ecef8ad9ca31a8372d0c353"
	r2Host    = r2Account + ".r2.cloudflarestorage.com"
	r2KeyID   = "0123456789abcdef0123456789abcdef"
	r2Key     = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	r2OtherID = "fedcba9876543210fedcba9876543210"
	// r2Limit is the harness's body limit, in place of the 64 MiB.
	r2Limit = 1 << 20
	r2Part  = "/uploads/big.bin?partNumber=1&uploadId=u-1"
)

// r2Hit is one request the fake R2 received: whether its whole body came, and
// the verdict of its signature check.
type r2Hit struct {
	method, uri string
	header      http.Header
	size        int64
	whole       bool
	err         error
}

type r2Upstream struct {
	mu   sync.Mutex
	hits []r2Hit
	// done gets one value per request once its body ended.
	done chan struct{}
}

func (up *r2Upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, readErr := io.ReadAll(r.Body)
	hit := r2Hit{method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), size: int64(len(body)), whole: readErr == nil && int64(len(body)) == r.ContentLength}
	id, key := r2KeyID, r2Key
	if strings.Contains(r.Header.Get("Authorization"), r2OtherID) {
		id = r2OtherID
	}
	hit.err = sigv4check.Check(r, body, id, key)
	up.mu.Lock()
	up.hits = append(up.hits, hit)
	up.mu.Unlock()
	w.Header().Set("ETag", `"etag"`)
	up.done <- struct{}{}
}

func (up *r2Upstream) received() []r2Hit {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]r2Hit(nil), up.hits...)
}

// newR2Harness is newHarness with an account's R2 S3 host sent to a fake that
// checks each signature, r2-main from the preset cloudflare-r2 on the token,
// r2-other stored for setToken to add, and a body limit of r2Limit.
func newR2Harness(t *testing.T) (*harness, *r2Upstream) {
	t.Helper()
	upCA := sharedUpstreamCA(t)
	up := &r2Upstream{done: make(chan struct{}, 16)}
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{r2Host: netip.MustParseAddr("127.0.0.1")}
		c.MaxBodyBytes = r2Limit
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	p := presets.CloudflareR2().ForRegions([]string{r2Account})
	cred := func(id string) store.Credential {
		return store.Credential{ID: id, Allow: p.Allow, Inject: p.Inject, Gate: p.Gate, Placeholder: "scro-" + id, Ciphertext: []byte("sealed " + id)}
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, cred("r2-main"), cred("r2-other"))
	h.state.secrets["r2-main"] = []byte(r2KeyID + ":" + r2Key)
	h.state.secrets["r2-other"] = []byte(r2OtherID + ":" + r2Key)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "r2-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	return h, up
}

func r2Auth(placeholder string) string {
	return "Authorization: AWS4-HMAC-SHA256 Credential=" + placeholder + "/20261023/auto/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=00\r\n"
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (h *harness) r2Do(method, target, head string, body []byte) result {
	h.t.Helper()
	if !strings.Contains(head, "Authorization:") {
		head += r2Auth("scro-r2-main")
	}
	return h.awsDo(r2Host, method+" "+target+" HTTP/1.1\r\nHost: {host}\r\n"+head+"Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+string(body))
}

// checkR2Refusal checks that r is kind in S3's error shape.
func checkR2Refusal(t *testing.T, r result, kind refusal) {
	t.Helper()
	spec := refusals[kind]
	code := "AccessDenied"
	if spec.status >= 500 {
		code = "ServiceUnavailable"
	}
	want := strings.SplitN(spec.reason, "{route}", 2)[0]
	if r.status != spec.status || r.header.Get("Content-Type") != "application/xml" ||
		!strings.HasPrefix(r.body, "<Error><Code>"+code+"</Code><Message>scro: "+xmlText(want)) {
		t.Fatalf("got %d %q %q, want %d %q", r.status, r.header.Get("Content-Type"), r.body, spec.status, spec.reason)
	}
}

// TestR2Buffered: a part with no declared SHA-256 is buffered up to the body
// limit, hashed for the gate and signed with the vault's key pair.
func TestR2Buffered(t *testing.T) {
	t.Parallel()
	h, up := newR2Harness(t)
	body := []byte("a small part")
	r := h.r2Do("PUT", r2Part, "X-Amz-Content-Sha256: UNSIGNED-PAYLOAD\r\nX-Amz-Security-Token: scro\r\n", body)
	if r.status != http.StatusOK {
		t.Fatalf("%d %q", r.status, r.body)
	}
	hit := up.received()[0]
	if hit.err != nil || hit.uri != r2Part || !hit.whole || hit.header.Get("X-Amz-Content-Sha256") != hexSum(body) || hit.header.Get("X-Amz-Security-Token") != "" {
		t.Fatalf("upstream got %+v", hit)
	}
	call := h.authorizeCalls()[0].req
	headers, _ := call["headers"].(map[string]any)
	if call["gate"] != "cloudflare" || call["body_streamed"] != false || call["body_sha256"] != hexSum(body) || call["signing"] != nil || headers["x-amz-content-sha256"] != nil {
		t.Fatalf("authorize call %v", call)
	}
	h.checkLogs()
}

// TestR2Streamed: a PUT that declares its SHA-256 streams past the body
// limit; the gate sees the digest and no body, and the connection serves the
// next request.
func TestR2Streamed(t *testing.T) {
	t.Parallel()
	h, up := newR2Harness(t)
	body := bytes.Repeat([]byte("r2-part-"), 3*r2Limit/8)
	conn, br := h.terminated(r2Host + ":443")
	for i, target := range []string{r2Part, "/uploads/single.bin"} {
		head := "PUT " + target + " HTTP/1.1\r\nHost: " + r2Host + "\r\n" + r2Auth("scro-r2-main") + "X-Amz-Content-Sha256: " + hexSum(body) +
			"\r\nIf-None-Match: *\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
		if _, err := conn.Write(append([]byte(head), body...)); err != nil {
			t.Fatal(err)
		}
		if r := readResult(t, br, "PUT"); r.status != http.StatusOK {
			t.Fatalf("%s: %d %q", target, r.status, r.body)
		}
		hit := up.received()[i]
		if hit.err != nil || hit.size != int64(len(body)) || !hit.whole || hit.header.Get("If-None-Match") != "*" {
			t.Fatalf("%s: upstream got %+v", target, hit)
		}
		call := h.authorizeCalls()[i].req
		headers, _ := call["headers"].(map[string]any)
		if call["body_streamed"] != true || call["body_sha256"] != "" || call["body_b64"] != "" || headers["x-amz-content-sha256"] != hexSum(body) {
			t.Fatalf("%s: authorize call %v", target, call)
		}
	}
	h.checkLogs()
}

// TestR2DigestMismatch: bytes that do not hash to the declared SHA-256 never
// all reach R2, whether the body is one read or many.
func TestR2DigestMismatch(t *testing.T) {
	t.Parallel()
	for name, size := range map[string]int{"one read": 10, "many reads": 3 * r2Limit} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, up := newR2Harness(t)
			body := bytes.Repeat([]byte("x"), size)
			sum := hexSum(body)
			body[len(body)-1] = 'y'
			checkR2Refusal(t, h.r2Do("PUT", r2Part, "X-Amz-Content-Sha256: "+sum+"\r\n", body), refR2Digest)
			for _, hit := range up.received() {
				if hit.whole {
					t.Fatalf("R2 got the whole body: %+v", hit)
				}
			}
		})
	}
}

// TestR2Refusals: what the proxy process refuses on an R2 host before it asks
// the gate.
func TestR2Refusals(t *testing.T) {
	t.Parallel()
	h, up := newR2Harness(t)
	for name, tc := range map[string]struct {
		target, head string
		body         []byte
		kind         refusal
	}{
		"R2 access key id":        {r2Part, "R2-Access-Key-Id: k\r\n", nil, refCloudflareR2Key},
		"R2 secret access key":    {r2Part, "R2-Secret-Access-Key: s\r\n", nil, refCloudflareR2Key},
		"cf header":               {r2Part, "Cf-Create-Bucket-If-Missing: true\r\n", nil, refCloudflareHeader},
		"copy source":             {"/uploads/k", "X-Amz-Copy-Source: /other/k\r\n", nil, refUndeclaredHeader},
		"aws-chunked":             {r2Part, "X-Amz-Content-Sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER\r\n", nil, refAWSChunked},
		"presigned URL":           {"/uploads/k?X-Amz-Signature=00", "", nil, refQueryAuth},
		"key not UriEncoded":      {"/uploads/a:k", "", nil, refNoCanonicalForm},
		"two digests that differ": {r2Part, "X-Amz-Content-Sha256: " + hexSum(nil) + "\r\nX-Amz-Checksum-Sha256: LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=\r\n", []byte("hello"), refR2Digest},
	} {
		r := h.r2Do("PUT", tc.target, tc.head, tc.body)
		t.Run(name, func(t *testing.T) { checkR2Refusal(t, r, tc.kind) })
	}
	// The client waits for 100 Continue, as botocore does, and reads the
	// refusal of a body over the limit without a digest instead.
	checkR2Refusal(t, h.awsDo(r2Host, "PUT "+r2Part+" HTTP/1.1\r\nHost: {host}\r\n"+r2Auth("scro-r2-main")+
		"Expect: 100-continue\r\nContent-Length: "+strconv.Itoa(r2Limit+1)+"\r\n\r\n"), refR2BodyTooLarge)
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatal("a refused request reached R2 or the gate")
	}
}

// TestR2PlaceholderPick: of two R2 credentials, the access key ID the client
// signs with picks one, and with none the request is refused.
func TestR2PlaceholderPick(t *testing.T) {
	t.Parallel()
	h, up := newR2Harness(t)
	h.setToken(func(tok *store.Token) { tok.Credentials = append(tok.Credentials, "r2-other") })
	if r := h.r2Do("POST", "/uploads/k?uploads=", r2Auth("scro-r2-other"), nil); r.status != http.StatusOK {
		t.Fatalf("%d %q", r.status, r.body)
	}
	if hit := up.received()[0]; hit.err != nil || !strings.Contains(hit.header.Get("Authorization"), r2OtherID+"/") {
		t.Fatalf("signed with %q (%v)", hit.header.Get("Authorization"), hit.err)
	}
	checkR2Refusal(t, h.r2Do("POST", "/uploads/k?uploads=", r2Auth("scro-unknown"), nil), refSeveralCredentials)
}

// TestR2GateDeny: a gate deny reaches the client in S3's error shape, and one
// in the v4 envelope fails closed.
func TestR2GateDeny(t *testing.T) {
	t.Parallel()
	h, up := newR2Harness(t)
	var body string
	deny := func(contentType, shape string) {
		h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, req map[string]any) {
			id, _ := req["request_id"].(string)
			body = strings.ReplaceAll(shape, "{id}", id)
			json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": contentType, "body": body, "pending_approval": true})
		})
	}
	deny("application/xml", "<Error><Code>ScroApprovalPending</Code><Message>scro: waiting</Message><RequestId>{id}</RequestId></Error>")
	data := []byte("part")
	if r := h.r2Do("PUT", r2Part, "X-Amz-Content-Sha256: "+hexSum(data)+"\r\n", data); r.status != 403 || r.body != body {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	deny("application/json", `{"success":false,"errors":[{"code":9403,"message":"scro: no"}],"messages":[],"result":null}`)
	checkR2Refusal(t, h.r2Do("DELETE", "/uploads/k", "", nil), refGateUnavailable)
	if len(up.received()) != 0 {
		t.Fatal("a denied request reached R2")
	}
}
