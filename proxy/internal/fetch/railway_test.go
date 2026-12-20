package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// railwayLookup is a persisted query of the gate railway's lookups, which
// writes decryptVariables as a literal (docs/design/railway.md §8.3).
const railwayLookup = "query($id: String!) { environment(id: $id) { id projectId sourceEnvironment { id } } }"

// newRailwayHarness is newHarness with the gate railway's fetch query listed,
// at its default budget, and backboard.railway.com dialing the fake upstream,
// which answers with the headers rateLimit sets. railway-ws holds a
// workspace token from the preset railway, railway-project a project token.
func newRailwayHarness(t *testing.T) *harness {
	t.Helper()
	sum := sha256.Sum256([]byte(railwayLookup))
	hs := newHarness(t, "SCRO_PROXY_GATE_RAILWAY_FETCH_QUERIES="+hex.EncodeToString(sum[:]))
	cfg := hs.h.cfg
	dial := cfg.Dial
	cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == railway.Host+":443" {
			address = "railway.amazonaws.com:443"
		}
		return dial(ctx, network, address)
	}
	var err error
	if hs.h, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	ws, project := presets.Railway(), presets.RailwayProject()
	hs.state.mu.Lock()
	hs.state.creds = append(hs.state.creds,
		store.Credential{ID: "railway-ws", Gate: railway.Gate, Ciphertext: []byte("sealed railway-ws"), Allow: ws.Allow, Deny: ws.Deny, Inject: ws.Inject},
		store.Credential{ID: "railway-project", Gate: railway.Gate, Ciphertext: []byte("sealed railway-project"), Allow: project.Allow, Deny: project.Deny, Inject: project.Inject})
	hs.state.secrets["railway-ws"] = "rw-real-ws-secret"
	hs.state.secrets["railway-project"] = "rw-real-project-secret"
	hs.state.mu.Unlock()
	return hs
}

// rateLimit makes the fake upstream answer status with Railway's rate limit
// headers.
func (hs *harness) rateLimit(status int, headers map[string]string) {
	hs.aws.setAnswer(func(w http.ResponseWriter) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(`{"data":{"environment":{"id":"e","projectId":"p","sourceEnvironment":null}}}`))
	})
}

func (hs *harness) railwayFetch(t *testing.T, cred, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return hs.do(t, seamSecret, fetchBody(cred, method, "https://"+railway.Host+path, body))
}

// TestRailwayFetch: the gate railway posts its persisted queries to
// /graphql/v2 with its credential's injection, a workspace token as a bearer
// token and a project token in project-access-token; each fetch spends the
// gate's budget of 20 a minute and leaves a fetch.call record naming the
// query's SHA-256 before the secret opens (docs/design/railway.md §8.3). Any
// other path, method or query is refused before the budget.
func TestRailwayFetch(t *testing.T) {
	hs := newRailwayHarness(t)
	hs.rateLimit(http.StatusOK, map[string]string{"X-RateLimit-Remaining": "900"})
	body := `{"query":` + quoted(railwayLookup) + `,"variables":{"id":"e"}}`
	sum := sha256.Sum256([]byte(railwayLookup))
	for i, c := range []struct{ cred, header, want string }{
		{"railway-ws", "Authorization", "Bearer rw-real-ws-secret"},
		{"railway-project", "Project-Access-Token", "rw-real-project-secret"},
	} {
		resp, got := decode(t, hs.railwayFetch(t, c.cred, "POST", railway.GraphQLPath, body))
		hit := hs.aws.received()[i]
		if resp.Status != http.StatusOK || !strings.Contains(string(got), `"projectId":"p"`) || hit.uri != railway.GraphQLPath ||
			hit.header.Get(c.header) != c.want || hit.header.Get("Content-Type") != "application/json" || hit.body != body {
			t.Fatalf("%s: %+v %s, upstream %+v", c.cred, resp, got, hit)
		}
		recs := hs.audit.records()
		want := `{"credential_id":"` + c.cred + `","gate":"railway","host":"backboard.railway.com:443","kind":"fetch.call","operation":"graphql:` + hex.EncodeToString(sum[:]) + `"}`
		if len(recs) != i+1 || recs[i].Kind != audit.KindFetchCall || string(recs[i].Action) != want {
			t.Fatalf("%s: audit records %+v", c.cred, recs)
		}
	}
	for name, c := range map[string]struct{ method, path, body string }{
		"GitHub's GraphQL path": {"POST", "/graphql", body},
		"another query":         {"POST", railway.GraphQLPath, graphQLBody("query { me { email } }")},
		"a query string":        {"POST", railway.GraphQLPath + "?x=1", body},
		"a GET":                 {"GET", railway.GraphQLPath, ""},
		"the up route":          {"POST", "/project/p/environment/e/up", body},
	} {
		if w := hs.railwayFetch(t, "railway-ws", c.method, c.path, c.body); w.Code != http.StatusForbidden && w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d %s", name, w.Code, w.Body)
		}
	}
	if len(hs.aws.received()) != 2 || len(hs.audit.records()) != 2 {
		t.Fatal("a refused fetch reached Railway or the audit log")
	}
	// The GitHub gate keeps /graphql alone.
	if w := hs.do(t, seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql/v2", graphQLBody(listedQuery))); w.Code != http.StatusForbidden {
		t.Fatalf("github on /graphql/v2: %d", w.Code)
	}
	for range railway.FetchPerMinute - 2 {
		decode(t, hs.railwayFetch(t, "railway-ws", "POST", railway.GraphQLPath, body))
	}
	w := hs.railwayFetch(t, "railway-ws", "POST", railway.GraphQLPath, body)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "3" || !strings.Contains(w.Body.String(), "budget exhausted") {
		t.Fatalf("past the budget of %d: %d %q %s", railway.FetchPerMinute, w.Code, w.Header().Get("Retry-After"), w.Body)
	}
	if n := len(hs.audit.records()); n != railway.FetchPerMinute {
		t.Fatalf("%d audit records, want one per charged fetch", n)
	}
}

// TestRailwayFetchFloor: an answer whose X-RateLimit-Remaining is under 50,
// or a 429, still goes back, and stops the gate railway's fetches until
// Railway's window resets, with Retry-After; then they go again.
func TestRailwayFetchFloor(t *testing.T) {
	hs := newRailwayHarness(t)
	body := `{"query":` + quoted(railwayLookup) + `}`
	fetch := func() *httptest.ResponseRecorder {
		return hs.railwayFetch(t, "railway-ws", "POST", railway.GraphQLPath, body)
	}
	hs.rateLimit(http.StatusOK, map[string]string{"X-RateLimit-Remaining": "50", "X-RateLimit-Reset": "30"})
	decode(t, fetch())
	hs.rateLimit(http.StatusOK, map[string]string{"X-RateLimit-Remaining": "49", "X-RateLimit-Reset": "120"})
	if resp, _ := decode(t, fetch()); resp.Headers["x-ratelimit-remaining"] != "49" {
		t.Fatalf("the answer under the floor: %+v", resp)
	}
	paused := func(retryAfter string) {
		t.Helper()
		w := fetch()
		var e errorBody
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != retryAfter || json.Unmarshal(w.Body.Bytes(), &e) != nil ||
			e.Error != "fetch paused: the upstream rate limit is under the floor" {
			t.Fatalf("paused: %d %q %s", w.Code, w.Header().Get("Retry-After"), w.Body)
		}
	}
	paused("120")
	hs.clock.Advance(119 * time.Second)
	paused("1")
	hs.clock.Advance(time.Second)
	hs.rateLimit(http.StatusTooManyRequests, map[string]string{"Retry-After": "600"})
	if resp, _ := decode(t, fetch()); resp.Status != http.StatusTooManyRequests {
		t.Fatalf("Railway's 429: %+v", resp)
	}
	paused("600")
	if n := len(hs.aws.received()); n != 3 {
		t.Fatalf("%d upstream requests, want none while paused", n)
	}
	// The pause is the gate's: the GitHub gate's fetches go on.
	if w := hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", "")); w.Code != http.StatusOK {
		t.Fatalf("github while railway is paused: %d", w.Code)
	}
}
