package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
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

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestCreatedID(t *testing.T) {
	t.Parallel()
	d1 := []string{"result", "uuid"}
	railway := []string{"data", "serviceCreate", "id"}
	for _, c := range []struct {
		name, body string
		path       []string
		id         string
		ok         bool
	}{
		{"a string id", `{"id":"148e"}`, []string{"id"}, "148e", true},
		{"a number id", `{"server":{"id":512}}`, []string{"server", "id"}, "512", true},
		{"a Cloudflare answer", `{"success":true,"errors":[],"result":{"uuid":"u-1"}}`, d1, "u-1", true},
		{"a Railway answer", `{"data":{"serviceCreate":{"id":"s-1"}}}`, railway, "s-1", true},
		{"a null errors", `{"errors":null,"data":{"serviceCreate":{"id":"s-1"}}}`, railway, "s-1", true},
		{"not JSON", `not-json`, []string{"id"}, "", false},
		{"cut JSON", `{"id":"148e"`, []string{"id"}, "", false},
		{"two JSON values", `{"id":"148e"}{"id":"old"}`, []string{"id"}, "", false},
		{"an array", `[{"id":"148e"}]`, []string{"id"}, "", false},
		{"no id", `{"name":"x"}`, []string{"id"}, "", false},
		{"an empty id", `{"id":""}`, []string{"id"}, "", false},
		{"a null id", `{"id":null}`, []string{"id"}, "", false},
		{"an object id", `{"id":{"id":"148e"}}`, []string{"id"}, "", false},
		{"a fraction", `{"id":1.5}`, []string{"id"}, "", false},
		{"zero", `{"id":0}`, []string{"id"}, "", false},
		{"success false", `{"success":false,"errors":[],"result":{"uuid":"u-1"}}`, d1, "", false},
		{"success of another type", `{"success":"true","result":{"uuid":"u-1"}}`, d1, "", false},
		{"errors beside data", `{"errors":[{"message":"x"}],"data":{"serviceCreate":{"id":"s-1"}}}`, railway, "", false},
		{"errors of another type", `{"errors":"x","data":{"serviceCreate":{"id":"s-1"}}}`, railway, "", false},
		{"no path", `{"id":"148e"}`, nil, "", false},
	} {
		if id, ok := createdID([]byte(c.body), c.path); id != c.id || ok != c.ok {
			t.Errorf("%s: createdID = %q, %v; want %q, %v", c.name, id, ok, c.id, c.ok)
		}
	}
}

// TestCreatedReport verifies that a create whose allow names created_id_path
// is reported with its id and nothing else of the answer before the agent
// reads that answer whole, and that any other create is not reported.
func TestCreatedReport(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	type answer struct {
		status   int
		encoding string
		body     []byte
		drop     bool
	}
	var mu sync.Mutex
	var upstream answer
	path := []string{"id"}
	var reports []map[string]any
	locked := func(f func()) {
		mu.Lock()
		defer mu.Unlock()
		f()
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a answer
		locked(func() { a = upstream })
		if a.drop {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/json")
		if a.encoding != "" {
			w.Header().Set("Content-Encoding", a.encoding)
		}
		w.WriteHeader(a.status)
		_, _ = w.Write(a.body)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	gateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/authorize":
			reply := map[string]any{"decision": "allow", "credential_id": "fly-main", "request_hash": expectedHash("fly-main", body)}
			locked(func() {
				if path != nil {
					reply["created_id_path"] = path
				}
			})
			_ = json.NewEncoder(w).Encode(reply)
		case "/v1/create-outcome":
			locked(func() { reports = append(reports, body) })
			_, _ = io.WriteString(w, `{"state":"tracked"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gateSrv.Close()

	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATE_URL=" + gateSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + strings.Repeat("s", 32),
		"SCRO_PROXY_AGENT_HOST=" + agentHostName,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{fly.MachinesHost: netip.MustParseAddr("127.0.0.1")}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = upAddr
			}
			return d.DialContext(ctx, network, address)
		}
		c.GateProcess = cfg.GateProcess
	})
	fl := presets.Fly()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "fly-main", Gate: fl.Gate, Allow: fl.Allow, Deny: fl.Deny, Inject: fl.Inject})
	h.state.secrets["fly-main"] = []byte("fly-secret-token")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "fly-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	create := func(a answer) (int, []byte, []map[string]any) {
		t.Helper()
		locked(func() { upstream, reports = a, nil })
		tc, br := h.terminated(fly.MachinesHost + ":443")
		defer tc.Close()
		body := `{"config":{}}`
		if _, err := io.WriteString(tc, "POST /v1/apps/shop/machines HTTP/1.1\r\nHost: "+fly.MachinesHost+"\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n"+body); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		var seen []map[string]any
		locked(func() { seen = append(seen, reports...) })
		return resp.StatusCode, got, seen
	}
	only := func(name string, seen []map[string]any, status float64, want map[string]any) {
		t.Helper()
		if len(seen) != 1 {
			t.Fatalf("%s: reports = %v, want one", name, seen)
		}
		got := seen[0]
		if id, _ := got["request_id"].(string); id == "" {
			t.Errorf("%s: report has no request_id", name)
		}
		delete(got, "request_id")
		if got["status"] != status {
			t.Errorf("%s: status = %v, want %v", name, got["status"], status)
		}
		delete(got, "status")
		if len(got) != len(want) {
			t.Errorf("%s: report = %v, want %v", name, got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %v, want %v", name, k, got[k], v)
			}
		}
	}
	ambiguous := map[string]any{"ambiguous": true}

	made := []byte(`{"id":"148e","name":"m","config":{"env":{"TOKEN":"hush"}}}`)
	status, got, seen := create(answer{status: 200, body: made})
	if status != 200 || !bytes.Equal(got, made) {
		t.Fatalf("create = %d %q", status, got)
	}
	only("a create", seen, 200, map[string]any{"resource_id": "148e"})

	conflict := []byte(`{"id":"old","error":"exists"}`)
	status, got, seen = create(answer{status: 409, body: conflict})
	if status != 409 || !bytes.Equal(got, conflict) {
		t.Fatalf("conflict = %d %q", status, got)
	}
	only("a failed create", seen, 409, map[string]any{})

	_, got, seen = create(answer{status: 200, body: []byte("not-json")})
	if string(got) != "not-json" {
		t.Fatalf("body = %q", got)
	}
	only("an answer that is not JSON", seen, 200, ambiguous)

	large := []byte(`{"id":"148e","pad":"` + strings.Repeat("x", createdPeekBytes) + `"}`)
	_, got, seen = create(answer{status: 200, body: large})
	if !bytes.Equal(got, large) {
		t.Fatalf("large body: %d bytes, want %d", len(got), len(large))
	}
	only("an answer over the limit", seen, 200, ambiguous)

	_, _, seen = create(answer{drop: true})
	only("no answer", seen, 0, ambiguous)

	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write(made)
	_ = zw.Close()
	_, _, seen = create(answer{status: 200, encoding: "br", body: zipped.Bytes()})
	only("an encoding the proxy process cannot read", seen, 200, ambiguous)

	locked(func() { path = nil })
	if _, _, seen = create(answer{status: 200, body: made}); len(seen) != 0 {
		t.Errorf("a create with no created_id_path was reported: %v", seen)
	}
}
