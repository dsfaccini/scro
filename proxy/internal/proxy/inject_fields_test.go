package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	fieldsPlaceholder = "scro-two-keys"
	fieldsSecret      = `{"app_key":"s3cr/et+va lue\"&x","pin":"pin-Zq/9?>~~"}`
	appKey            = `s3cr/et+va lue"&x`
	pin               = "pin-Zq/9?>~~"
)

// addFieldsCredential replaces what the harness's token holds with one
// credential of three fields, sent on the test host by place.
func addFieldsCredential(h *harness, place ...store.Placement) {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID: "two-keys", Placeholder: fieldsPlaceholder,
		Allow: []allowlist.Rule{{Host: h.ghHost, Methods: []string{"*"}, Path: "/**"}},
		Fields: []store.Field{
			{Name: "client_id", Kind: store.FieldIdentifier, Value: "client.access"},
			{Name: "app_key", Kind: store.FieldSecret},
			{Name: "pin", Kind: store.FieldSecret},
		},
		Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeFields, Place: place}},
	})
	h.state.secrets["two-keys"] = []byte(fieldsSecret)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = []string{"two-keys"}
	h.state.tokens[h.tokenID] = tok
}

func headerPlace(name, value string) store.Placement {
	return store.Placement{In: store.PlaceHeader, Name: name, Value: value}
}

func queryPlace(name, value string) store.Placement {
	return store.Placement{In: store.PlaceQuery, Name: name, Value: value}
}

var basicPlace = store.Placement{In: store.PlaceBasic, Value: "{client_id}:{pin}"}

func TestFieldsAttach(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	addFieldsCredential(h, headerPlace("X-Client-Id", "{client_id}"), headerPlace("X-App-Key", "Key {app_key}"), basicPlace, queryPlace("apikey", "{pin}"))
	r := h.get("/svc?a=1&APIKEY=mine&b=x%20y&%61pikey=again", http.Header{
		"X-Client-Id": {"mine"}, "X-App-Key": {fieldsPlaceholder}, "Authorization": {basicAuth("me", fieldsPlaceholder)}, "Cookie": {"s=1"},
	})
	if r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	hits := h.hits()
	if len(hits) != 1 {
		t.Fatalf("%d upstream requests", len(hits))
	}
	got := hits[0]
	for name, want := range map[string]string{
		"X-Client-Id": "client.access", "X-App-Key": "Key " + appKey, "Cookie": "",
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("client.access:"+pin)),
	} {
		if v := strings.Join(got.header.Values(name), "|"); v != want {
			t.Errorf("%s = %q, want %q", name, v, want)
		}
	}
	if want := "/svc?a=1&b=x%20y&apikey=" + queryValue(pin); got.uri != want {
		t.Errorf("sent %q, want %q", got.uri, want)
	}
	for _, secret := range []string{appKey, pin, queryValue(pin), base64.StdEncoding.EncodeToString([]byte("client.access:" + pin))} {
		if strings.Contains(h.logs.String(), secret) {
			t.Error("a log line carries a sealed field")
		}
	}
}

// TestFieldsScrubbed: an answer that holds a sealed field in any form the
// request or a service may write it in reaches the client without it, and an
// identifier stays.
func TestFieldsScrubbed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	addFieldsCredential(h, headerPlace("X-App-Key", "{app_key}"), basicPlace, queryPlace("apikey", "{pin}"))
	pair := "client.access:" + pin
	for name, form := range map[string]string{
		"app key": appKey, "app key as JSON": `s3cr/et+va lue\"&x`, "app key as JSON with an escaped slash": `s3cr\/et+va lue\"&x`,
		"app key as HTML-safe JSON": `s3cr/et+va lue\"\u0026x`, "app key in a query": url.QueryEscape(appKey), "app key in a path": url.PathEscape(appKey),
		"app key by quote": "s3cr/et%2Bva%20lue%22%26x", "app key by encodeURI": "s3cr/et+va%20lue%22&x",
		"app key by URLSearchParams, lowercase": "s3cr%2fet%2bva+lue%22%26x", "pin": pin, "pin in a query": url.QueryEscape(pin), "pin in a query, lowercase": lowerHex(url.QueryEscape(pin)),
		"pair": pair, "pair in base64": base64.StdEncoding.EncodeToString([]byte(pair)),
		"pair in base64 as JSON with an escaped slash": strings.ReplaceAll(base64.StdEncoding.EncodeToString([]byte(pair)), "/", `\/`),
		"pair in URL base64":                           base64.URLEncoding.EncodeToString([]byte(pair)),
		"pair in raw base64":                           base64.RawStdEncoding.EncodeToString([]byte(pair)), "pair in raw URL base64": base64.RawURLEncoding.EncodeToString([]byte(pair)),
	} {
		h.mu.Lock()
		h.upstream = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Echo", form)
			w.Header().Set("Location", "https://elsewhere.example.com/?"+r.URL.RawQuery)
			w.Write([]byte("<" + form + "> client.access"))
		}
		h.mu.Unlock()
		r := h.get("/svc", nil)
		if r.status != http.StatusOK || r.body != "<"+Redacted+"> client.access" {
			t.Errorf("%s: %d %q", name, r.status, r.body)
		}
		if v := r.header.Get("X-Echo"); v != Redacted {
			t.Errorf("%s in a header: %q", name, v)
		}
		if v := r.header.Get("Location"); strings.Contains(v, queryValue(pin)) {
			t.Error("the location carries the query value")
		}
	}
}

// TestURLForms: each common encoder's form of a value is one of urlForms.
func TestURLForms(t *testing.T) {
	t.Parallel()
	for secret, forms := range map[string][]string{
		"ab/c+dEf==": {"ab/c%2BdEf%3D%3D", "ab%2Fc%2BdEf%3D%3D", "ab%2fc%2bdEf%3d%3d", "ab/c+dEf=="},
		"p@ss!word":  {"p%40ss!word", "p%40ss%21word", "p@ss!word"},
		"p~ss@w":     {"p%7Ess%40w", "p~ss%40w"},
	} {
		got := urlForms(secret)
		for _, form := range forms {
			if !slices.Contains(got, form) {
				t.Errorf("urlForms(%q) lacks %q", secret, form)
			}
		}
	}
}

// TestFieldsRefuseAmbiguousQuery: a parameter the service could read as the
// credential's own is refused before anything is sent.
func TestFieldsRefuseAmbiguousQuery(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                       "k=v%20w",
		"a=1&k=x&K=y":            "a=1&k=v%20w",
		"a=%zz&%6B=x":            "a=%zz&k=v%20w",
		"kk=1&a=k":               "kk=1&a=k&k=v%20w",
		"%zz=1":                  "",
		"a=1;k=2":                "",
		"a=1;b=2":                "a=1;b=2&k=v%20w",
		"k":                      "k=v%20w",
		"&&a=1&":                 "a=1&k=v%20w",
		"redirect=https://x/?k=": "redirect=https://x/?k=&k=v%20w",
	} {
		got, err := setQuery(in, "k", "v w")
		if got != want || (err != nil) != (want == "") {
			t.Errorf("setQuery(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	h := newHarness(t)
	addFieldsCredential(h, headerPlace("X-App-Key", "{app_key}"), queryPlace("apikey", "{pin}"))
	if r := h.get("/svc?a=1;apikey=mine", nil); r.status == http.StatusOK || len(h.hits()) != 0 {
		t.Fatalf("%d, %d upstream requests", r.status, len(h.hits()))
	}
	// Remove gated credentials on h.ghHost so carriesOwnLogin evaluates on this host.
	h.state.mu.Lock()
	h.state.creds = slices.DeleteFunc(h.state.creds, func(c store.Credential) bool { return c.ID != "two-keys" })
	h.state.mu.Unlock()
	// A semicolon-separated placeholder beside an own-login header must not bypass
	// the ambiguous-query refusal by being treated as an own login.
	if r := h.get("/svc?a=1;apikey="+fieldsPlaceholder, http.Header{"Authorization": {"Bearer own"}}); r.status == http.StatusOK || len(h.hits()) != 0 {
		t.Fatalf("semicolon placeholder beside own login: %d, %d upstream requests", r.status, len(h.hits()))
	}
	// A Basic placeholder in the username must not be misclassified as an own login
	// when the password is not an identifier.
	if r := h.get("/svc", http.Header{"Authorization": {basicAuth(fieldsPlaceholder, "x")}}); r.status != http.StatusOK {
		t.Fatalf("basic username placeholder: %d %s", r.status, r.body)
	}
	if len(h.hits()) != 1 || h.hits()[0].header.Get("X-App-Key") != appKey {
		t.Fatalf("basic username placeholder did not attach fields: %+v", h.hits())
	}
}

// TestFieldsPlaceholderPicks: beside another credential on the host, the
// placeholder picks the one with fields from each place it fills.
func TestFieldsPlaceholderPicks(t *testing.T) {
	t.Parallel()
	place := []store.Placement{headerPlace("X-Client-Id", "{client_id}"), headerPlace("X-App-Key", "Key {app_key}"), basicPlace, queryPlace("apikey", "{app_key}")}
	for name, c := range map[string]struct {
		path   string
		header http.Header
		picked bool
	}{
		"a header":                              {"/repos/o/r", http.Header{"X-App-Key": {fieldsPlaceholder}}, true},
		"a templated header":                    {"/repos/o/r", http.Header{"X-App-Key": {"Key " + fieldsPlaceholder}}, true},
		"a Basic password":                      {"/repos/o/r", http.Header{"Authorization": {basicAuth("client.access", fieldsPlaceholder)}}, true},
		"a Basic username":                      {"/repos/o/r", http.Header{"Authorization": {basicAuth(fieldsPlaceholder, "x")}}, true},
		"a query parameter":                     {"/repos/o/r?apikey=" + fieldsPlaceholder, nil, true},
		"a query parameter beside an own login": {"/repos/o/r?apikey=" + fieldsPlaceholder, http.Header{"Authorization": {"Bearer own"}}, true},
		"another parameter":                     {"/repos/o/r?other=" + fieldsPlaceholder, nil, false},
		"nothing":                               {"/repos/o/r", nil, false},
	} {
		h := newHarness(t)
		addFieldsCredential(h, place...)
		h.state.mu.Lock()
		tok := h.state.tokens[h.tokenID]
		tok.Credentials = []string{"github-main", "two-keys"}
		h.state.tokens[h.tokenID] = tok
		h.state.mu.Unlock()
		r := h.get(c.path, c.header)
		sent := false
		for _, hit := range h.hits() {
			sent = sent || hit.header.Get("X-Client-Id") == "client.access"
		}
		if sent != c.picked || c.picked && r.status != http.StatusOK {
			t.Errorf("%s: %d %s, sent the fields: %t", name, r.status, r.body, sent)
		}
	}
}

// TestFieldsBadSecretFailsClosed: a stored secret that does not hold the
// credential's fields sends nothing, and no answer or log names its value.
func TestFieldsBadSecretFailsClosed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	addFieldsCredential(h, headerPlace("X-App-Key", "{app_key}"), basicPlace)
	h.state.mu.Lock()
	h.state.secrets["two-keys"] = []byte(`{"app_key":"sensitive"}`)
	h.state.mu.Unlock()
	r := h.get("/svc", nil)
	if r.status == http.StatusOK || len(h.hits()) != 0 || strings.Contains(r.body+h.logs.String(), "sensitive") {
		t.Fatalf("%d %s, %d upstream requests", r.status, r.body, len(h.hits()))
	}
}

func TestSocketInjectionFields(t *testing.T) {
	t.Parallel()
	inj := store.Injection{Scheme: store.SchemeFields, Place: []store.Placement{headerPlace("X-App-Key", "{app_key}")}}
	if !socketInjection(inj) {
		t.Error("a socket refuses header placements")
	}
	inj.Place = append(inj.Place, queryPlace("k", "{pin}"))
	if socketInjection(inj) {
		t.Error("a socket takes a query placement")
	}
}

func TestFieldsWorstCase8x4KiBBoundedAndScrubbed(t *testing.T) {
	const (
		nFields   = 8
		fieldSize = 4 << 10
	)
	fields := make([]store.Field, nFields)
	places := make([]store.Placement, nFields)
	secretMap := make(map[string]string, nFields)
	for i := range nFields {
		name := fmt.Sprintf("k%d", i)
		fields[i] = store.Field{Name: name, Kind: store.FieldSecret}
		if i == 0 {
			places[i] = store.Placement{In: store.PlaceBasic, Value: fmt.Sprintf("{k0}:{%s}", "k1")}
		} else {
			places[i] = headerPlace(fmt.Sprintf("X-K-%d", i), fmt.Sprintf("Hdr%d {%s}", i, name))
		}
		buf := make([]byte, fieldSize)
		for j := range buf {
			c := byte('A' + ((i*17 + j*29) % 26))
			if (i+j)%11 == 0 {
				c = byte('0' + ((i + j) % 10))
			}
			buf[j] = c
		}
		secretMap[name] = string(buf)
	}
	secretJSON, err := json.Marshal(secretMap)
	if err != nil {
		t.Fatal(err)
	}
	cred := store.Credential{
		ID:     "max-fields",
		Fields: fields,
		Inject: []store.Injection{{Host: "example.com:443", Scheme: store.SchemeFields, Place: places}},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/test", nil)
	forms, spec, err := injectFields(req, cred, cred.Inject[0], secretJSON)
	if err != nil {
		t.Fatalf("injectFields: %v", err)
	}
	defer clearAll(forms)

	budget := redact.NewBudget(redact.DefaultBudgetBytes)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	red, rel, err := budget.Compile(t.Context(), spec, []byte(Redacted))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer rel()

	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("injectFields 8x4KiB x8 placements: table=%d bytes (%.2f MiB), heapDelta=%d bytes (%.2f MiB)",
		red.MemoryBytes(), float64(red.MemoryBytes())/(1<<20),
		int64(after.HeapAlloc)-int64(before.HeapAlloc), float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/(1<<20))

	if red.MemoryBytes() > 3<<20 {
		t.Fatalf("redactor table too large: %d bytes", red.MemoryBytes())
	}
	// Every raw secret field and exact Basic wire form must be scrubbed.
	for i := range nFields {
		v := secretMap[fmt.Sprintf("k%d", i)]
		if got := red.RedactString("leak=" + v); got != "leak="+Redacted {
			t.Fatalf("field k%d not scrubbed", i)
		}
	}
	basicWire := base64.StdEncoding.EncodeToString([]byte(secretMap["k0"] + ":" + secretMap["k1"]))
	if got := red.RedactString("auth=" + basicWire); got != "auth="+Redacted {
		t.Fatalf("basic wire form not scrubbed")
	}
}

func TestFieldsRejectsOversizedRenderedPlacement(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("A", 4096)
	secretJSON, _ := json.Marshal(map[string]string{"s": big})
	// Repeat {s} 5 times -> 20 KiB > store.MaxRenderedPlacementBytes (16 KiB).
	cred := store.Credential{
		ID:     "amp-fields",
		Fields: []store.Field{{Name: "s", Kind: store.FieldSecret}},
		Inject: []store.Injection{{
			Host:   "example.com:443",
			Scheme: store.SchemeFields,
			Place:  []store.Placement{headerPlace("X-Amp", "{s}{s}{s}{s}{s}")},
		}},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/test", nil)
	if _, _, err := injectFields(req, cred, cred.Inject[0], secretJSON); err == nil {
		t.Fatal("expected oversized rendered placement to be rejected")
	}
}

func TestFieldsQueryWireValueAlwaysTier1Scrubbed(t *testing.T) {
	t.Parallel()
	// Verify both a short (< MinEncodedLen) and an oversized (> 512 B)
	// PlaceQuery secret containing percent-encoded characters have their exact
	// as-sent queryValue scrubbed unconditionally even when Tier 2 derived
	// capacity is completely exhausted.
	shortSecret := "a+b/c"
	oversizedSecret := "Q+/" + strings.Repeat("Z", 520) + " end"
	shortWire := queryValue(shortSecret)
	oversizedWire := queryValue(oversizedSecret)
	if shortWire == shortSecret || oversizedWire == oversizedSecret {
		t.Fatal("test secrets must change under queryValue")
	}

	cred := store.Credential{
		ID: "query-tier1",
		Fields: []store.Field{
			{Name: "short_k", Kind: store.FieldSecret},
			{Name: "big_k", Kind: store.FieldSecret},
		},
		Inject: []store.Injection{{
			Host:   "example.com:443",
			Scheme: store.SchemeFields,
			Place: []store.Placement{
				queryPlace("s", "{short_k}"),
				queryPlace("b", "{big_k}"),
			},
		}},
	}
	secretJSON, err := json.Marshal(map[string]string{
		"short_k": shortSecret,
		"big_k":   oversizedSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/test", nil)
	forms, spec, err := injectFields(req, cred, cred.Inject[0], secretJSON)
	if err != nil {
		t.Fatalf("injectFields: %v", err)
	}
	defer clearAll(forms)

	// Exhaust Tier 2 derived cap completely before compiling.
	filler := []byte(strings.Repeat("D", redact.DefaultMaxDerivedPatternBytes))
	spec.DerivedLiterals = append([][]byte{filler}, spec.DerivedLiterals...)

	red := redact.New(spec, []byte(Redacted))
	defer red.Clear()

	if got := red.RedactString("url=?s=" + shortWire); got != "url=?s="+Redacted {
		t.Fatalf("short PlaceQuery wire value not scrubbed: %q", got)
	}
	if got := red.RedactString("url=?b=" + oversizedWire); got != "url=?b="+Redacted {
		t.Fatalf("oversized PlaceQuery wire value not scrubbed: %q", got)
	}
}

func TestRedactorBudgetExhaustionFailsClosed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.proxy.redactors = redact.NewBudget(1) // smaller than any compiled redactor
	r := h.get("/repos/o/r", nil)
	if r.status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body=%s)", r.status, r.body)
	}
	if len(h.hits()) != 0 {
		t.Fatalf("upstream was called despite exhausted redactor budget")
	}
}

func TestRedactorBudgetWaitUnblocksOnLockStopAndTimeout(t *testing.T) {
	t.Parallel()
	// 1. Timeout bounds wait when budget stays full (never hangs indefinitely).
	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.proxy.cfg.GateTimeout = 80 * time.Millisecond
		h.proxy.redactors = redact.NewBudget(1 << 20)
		rel, err := h.proxy.redactors.Reserve(t.Context(), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer rel()
		start := time.Now()
		r := h.get("/repos/o/r", nil)
		elapsed := time.Since(start)
		if r.status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 (body=%s)", r.status, r.body)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("waited too long on exhausted budget: %v", elapsed)
		}
	})

	// 2. Vault lock unblocks waiting compile immediately.
	t.Run("vault_lock", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.proxy.cfg.GateTimeout = 10 * time.Second
		h.proxy.redactors = redact.NewBudget(1 << 20)
		rel, err := h.proxy.redactors.Reserve(t.Context(), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer rel()

		done := make(chan result, 1)
		go func() {
			done <- h.get("/repos/o/r", nil)
		}()
		waitCtx, cancelWait := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancelWait()
		if !h.proxy.redactors.WaitForWaiters(waitCtx, 1) {
			t.Fatal("request did not park on redactor budget")
		}
		h.state.mu.Lock()
		h.state.unlocked = false
		h.state.mu.Unlock()
		h.proxy.WindowClosed()

		select {
		case r := <-done:
			if r.status != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503 (body=%s)", r.status, r.body)
			}
			if !strings.Contains(r.body, "vault locked") {
				t.Fatalf("expected vault locked refusal, got %q", r.body)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("request did not unblock on vault lock")
		}
	})

	// 3. Proxy stop unblocks compileRedactor immediately.
	t.Run("proxy_stop", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.proxy.cfg.GateTimeout = 10 * time.Second
		h.proxy.redactors = redact.NewBudget(1 << 20)
		rel, err := h.proxy.redactors.Reserve(t.Context(), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer rel()

		done := make(chan error, 1)
		go func() {
			_, _, err := h.proxy.compileRedactor(context.Background(), redact.Spec{Seeds: [][]byte{[]byte("sk-stop-test-1234")}}, nil)
			done <- err
		}()
		waitCtx, cancelWait := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancelWait()
		if !h.proxy.redactors.WaitForWaiters(waitCtx, 1) {
			t.Fatal("compileRedactor did not park on redactor budget")
		}
		h.proxy.Close()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected error when proxy stopped during compile wait")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("compileRedactor did not unblock on proxy Close")
		}
	})
}
